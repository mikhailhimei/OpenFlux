//go:build linux

package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed panel.html
var panelHTML string

var panel = template.Must(template.New("panel").Parse(panelHTML))

type admin struct {
	mu           sync.Mutex
	dir, binary  string
	publicURL    string
	logger       *log.Logger
	state        state
	password     [32]byte
	secureCookie bool
	sessions     map[string]time.Time
	lastFailure  time.Time
	workers      map[string]*worker
}

type request struct {
	Carrier  string `json:"carrier,omitempty"`
	Action   string `json:"action"`
	ID       string `json:"id"`
	Document string `json:"document"`
	Direct   string `json:"direct,omitempty"`
}

type view struct {
	Authenticated               bool
	CSRF                        string
	Rules, Message, Link, Token string
	Users                       []userView
	Routing, Preview, CanApply  bool
	RoutingJSON                 string
	RoutingRows                 []routingRow
}

type userView struct {
	user
	Running bool
}

func (a *admin) dashboard(w http.ResponseWriter, v view) {
	if v.Authenticated {
		v.Rules = a.state.Rules
		if v.Routing && !v.Preview {
			v.RoutingJSON = a.state.RoutingJSON
			v.RoutingRows, _, _ = readRoutingJSON(v.RoutingJSON)
		}
		for _, u := range a.state.Users {
			entry := userView{user: u}
			if worker := a.workers[u.ID]; worker != nil {
				select {
				case <-worker.done:
				default:
					entry.Running = true
				}
			}
			v.Users = append(v.Users, entry)
		}
		sort.Slice(v.Users, func(i, j int) bool { return v.Users[i].ID < v.Users[j].ID })
	}
	if err := panel.Execute(w, v); err != nil {
		a.logger.Print(err)
	}
}

func (a *admin) web(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	routing := r.URL.Query().Get("tab") == "routing"
	limit := int64(16 << 10)
	if routing {
		limit = 256 << 10
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if r.Method == http.MethodPost {
		var err error
		if routing && strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			err = r.ParseMultipartForm(limit)
			if r.MultipartForm != nil {
				defer r.MultipartForm.RemoveAll()
			}
		} else {
			err = r.ParseForm()
		}
		if err != nil {
			http.Error(w, "Некорректная форма", http.StatusBadRequest)
			return
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	var session string
	if c, err := r.Cookie("openflux_admin"); err == nil {
		session = c.Value
	}
	now := time.Now()
	auth := a.sessions[session].After(now)
	// Bind authenticated forms to the session and the login form to a
	// short-lived browser cookie. The proxy can rewrite Host independently.
	formSecret := session
	if !auth {
		formSecret = ""
		if c, err := r.Cookie("openflux_login"); err == nil && len(c.Value) == 64 {
			formSecret = c.Value
		}
		if formSecret == "" && r.Method == http.MethodGet {
			formSecret = token()
			http.SetCookie(w, &http.Cookie{Name: "openflux_login", Value: formSecret,
				Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
				Secure: a.secureCookie, MaxAge: 600})
		}
	}
	hash := tokenHash("openflux form:" + formSecret)
	v := view{Authenticated: auth, Routing: routing, CSRF: hex.EncodeToString(hash[:])}
	if r.Method == http.MethodGet {
		a.dashboard(w, v)
		return
	}
	if formSecret == "" || subtle.ConstantTimeCompare([]byte(v.CSRF), []byte(r.PostFormValue("csrf"))) != 1 {
		http.Error(w, "Обновите страницу и отправьте форму снова", http.StatusForbidden)
		return
	}
	action := r.PostFormValue("action")
	if !auth {
		if action != "login" {
			http.Error(w, "Требуется вход", http.StatusUnauthorized)
			return
		}
		pass := tokenHash(r.PostFormValue("password"))
		if now.Sub(a.lastFailure) < time.Second {
			w.WriteHeader(http.StatusTooManyRequests)
			v.Message = "Повторите попытку через секунду"
		} else if subtle.ConstantTimeCompare(a.password[:], pass[:]) != 1 {
			a.lastFailure = now
			w.WriteHeader(http.StatusUnauthorized)
			v.Message = "Неверный пароль"
		} else {
			for id, expiry := range a.sessions {
				if !expiry.After(now) {
					delete(a.sessions, id)
				}
			}
			session = token()
			expiry := newCookieExpiry()
			a.sessions[session] = expiry
			a.cookie(w, session, expiry)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		a.dashboard(w, v)
		return
	}
	var err error
	switch action {
	case "logout":
		delete(a.sessions, session)
		a.cookie(w, "", time.Unix(1, 0))
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	case "routing-preview", "routing-json":
		v.Routing = true
		err = a.routingImport(r, &v, action == "routing-json")
	case "routing", "token":
		v.Token, err = a.settings(r, action)
	default:
		var u user
		u, err = a.change(action, r.PostFormValue("id"), r.PostFormValue("document"), r.PostFormValue("direct"), r.PostFormValue("carrier"))
		if err == nil && (action == "create" || action == "link") {
			v.Link, err = a.profileLink(u)
			if err == nil && v.Link == "" {
				v.Message = "Профиль ожидает документ. Для ссылки настройки укажите OPENFLUX_PUBLIC_URL."
			}
		}
	}
	if err != nil {
		v.Message = err.Error()
		w.WriteHeader(errorStatus(err))
	} else if v.Token == "" && v.Link == "" && v.Message == "" {
		next := "/"
		if v.Routing {
			next = "/?tab=routing"
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	a.dashboard(w, v)
}

func (a *admin) cookie(w http.ResponseWriter, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{Name: "openflux_admin", Value: value, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: a.secureCookie, Expires: expires})
}

func (a *admin) routingImport(r *http.Request, v *view, apply bool) error {
	v.Preview = true
	v.RoutingJSON = strings.TrimSpace(r.PostFormValue("routing_json"))
	if r.MultipartForm != nil && len(r.MultipartForm.File["routing_file"]) > 0 {
		file, _, err := r.FormFile("routing_file")
		if err != nil {
			return err
		}
		defer file.Close()
		raw, err := io.ReadAll(file)
		if err != nil {
			return err
		}
		v.RoutingJSON = strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
	}
	rows, policy, err := readRoutingJSON(v.RoutingJSON)
	if err != nil {
		return err
	}
	v.RoutingRows = rows
	if !apply {
		v.CanApply = true
		v.Message = "Предпросмотр. Действующие правила ещё не изменены."
		return nil
	}
	next := a.state
	next.RoutingJSON = v.RoutingJSON
	next.RoutingPolicy = policy
	if err := writeState(a.dir, next); err != nil {
		a.logger.Print(err)
		return errStorage
	}
	restart := !slices.Equal(a.state.RoutingPolicy, next.RoutingPolicy)
	a.state = next
	if restart {
		a.restartWorkers()
	}
	return nil
}

func (a *admin) restartWorkers() {
	for id := range a.workers {
		a.stop(id)
	}
	a.reconcile()
}

func (a *admin) settings(r *http.Request, action string) (string, error) {
	next := a.state
	var value string
	var err error
	switch action {
	case "routing":
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		next.Rules = strings.TrimSpace(r.PostFormValue("rules"))
		next.Prefixes, err = resolveRules(ctx, next.Rules)
	case "token":
		value = token()
		next.TokenHash = tokenHash(value)
	}
	if err != nil {
		return "", err
	}
	if err := writeState(a.dir, next); err != nil {
		a.logger.Print(err)
		return "", errStorage
	}
	a.state = next
	if action == "routing" {
		a.restartWorkers()
	}
	return value, nil
}

func (a *admin) api(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	kind, secret, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	hash := tokenHash(secret)
	a.mu.Lock()
	defer a.mu.Unlock()
	if !strings.EqualFold(kind, "Bearer") || subtle.ConstantTimeCompare(hash[:], a.state.TokenHash[:]) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		jsonError(w, http.StatusUnauthorized, "Нужен действующий API-токен")
		return
	}
	var req request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
		jsonError(w, http.StatusBadRequest, "Некорректный JSON")
		return
	}
	u, err := a.change(req.Action, req.ID, req.Document, req.Direct, req.Carrier)
	if err != nil {
		jsonError(w, errorStatus(err), err.Error())
		return
	}
	response := map[string]any{"id": u.ID, "enabled": u.Enabled}
	if req.Action == "create" || req.Action == "link" {
		link, err := a.profileLink(u)
		if err != nil {
			jsonError(w, http.StatusInternalServerError, "Не удалось создать ссылку")
			return
		}
		if link != "" {
			response["url"] = link
		}
		response["document_required"] = u.Document == ""
	}
	if req.Action == "create" {
		w.WriteHeader(http.StatusCreated)
	}
	_ = json.NewEncoder(w).Encode(response)
}

func errorStatus(err error) int {
	if errors.Is(err, errStorage) {
		return http.StatusInternalServerError
	}
	return http.StatusBadRequest
}

func jsonError(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func (a *admin) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.web)
	mux.HandleFunc("POST /{$}", a.web)
	mux.HandleFunc("POST /api/setup/document", a.bindDocument)
	mux.Handle("POST /api/users", http.NewCrossOriginProtection().Handler(http.HandlerFunc(a.api)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

func main() {
	addr := flag.String("listen", "127.0.0.1:3000", "HTTP listen address")
	dir := flag.String("state", "./admin-data", "state directory")
	binary := flag.String("openflux", "openflux", "path to the OpenFlux binary")
	secure := flag.Bool("secure-cookie", false, "require HTTPS for admin session cookies")
	flag.Parse()

	publicURL, err := setupOrigin(os.Getenv("OPENFLUX_PUBLIC_URL"))
	if err != nil {
		log.Fatal(err)
	}
	pwd := os.Getenv("OPENFLUX_ADMIN_PASSWORD")
	if len(pwd) < 12 {
		log.Fatal("Set OPENFLUX_ADMIN_PASSWORD to at least 12 characters")
	}
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		log.Fatal("Run the OpenFlux admin on Linux or in the provided container")
	}
	if err := os.MkdirAll(*dir, 0700); err != nil {
		log.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(*dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Fatalf("Lock admin state: %v", err)
	}
	core, err := exec.LookPath(*binary)
	if err != nil {
		log.Fatalf("Find exit binary: %v", err)
	}
	s, err := readState(*dir)
	if err != nil {
		log.Fatal(err)
	}
	a := &admin{dir: *dir, binary: core, publicURL: publicURL, logger: log.Default(), state: s,
		password: tokenHash(pwd), secureCookie: *secure, sessions: make(map[string]time.Time),
		workers: make(map[string]*worker)}
	server := &http.Server{Addr: *addr, Handler: a.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 25 * time.Second, IdleTimeout: time.Minute}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	a.mu.Lock()
	a.reconcile()
	a.mu.Unlock()
	var serveErr error
loop:
	for {
		select {
		case serveErr = <-done:
			break loop
		case <-ctx.Done():
			break loop
		case <-ticker.C:
			a.mu.Lock()
			a.reconcile()
			a.mu.Unlock()
		}
	}
	drain, finish := context.WithTimeout(context.Background(), 6*time.Second)
	defer finish()
	if err := server.Shutdown(drain); err != nil {
		_ = server.Close()
	}
	a.mu.Lock()
	for id := range a.workers {
		a.stop(id)
	}
	a.mu.Unlock()
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Fatal(serveErr)
	}
}
