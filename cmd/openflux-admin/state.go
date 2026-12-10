//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/p1neappleXpress/OpenFlux/share"
)

type user struct {
	ID       string `json:"id"`
	Document string `json:"document"`
	Direct   string `json:"direct,omitempty"`
	Carrier  string `json:"carrier,omitempty"`
	Secret   string `json:"secret"`
	Enabled  bool   `json:"enabled"`
}

type state struct {
	Document      string          `json:"document"`
	TokenHash     [32]byte        `json:"token_hash"`
	Rules         string          `json:"rules"`
	RoutingJSON   string          `json:"routing_json,omitempty"`
	RoutingPolicy []string        `json:"routing_policy,omitempty"`
	Prefixes      []string        `json:"prefixes"`
	Users         map[string]user `json:"users"`
}

var (
	userID  = regexp.MustCompile(`^[A-Z][0-9]{1,15}$`)
	docPath = regexp.MustCompile(`^/edit/d/[A-Za-z0-9_-]+/?$`)
	domain  = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
)

func documentURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "docs.yandex.ru") ||
		u.User != nil || len(raw) > 2048 || !docPath.MatchString(u.Path) {
		return "", errors.New("Нужна ссылка https://docs.yandex.ru/edit/d/…")
	}
	u.Host = "docs.yandex.ru"
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.Fragment = ""
	return u.String(), nil
}

func availableDocument(s state, id, document string) (string, error) {
	doc, err := documentURL(document)
	if err != nil {
		return "", err
	}
	parsed, _ := url.Parse(doc)
	for _, other := range s.Users {
		if other.ID == id || other.Document == "" {
			continue
		}
		otherDoc, err := url.Parse(other.Document)
		if err == nil && otherDoc.Path == parsed.Path {
			return "", errors.New("Этот документ уже используется другим пользователем")
		}
	}
	return doc, nil
}

func readState(dir string) (state, error) {
	s := state{Users: make(map[string]user)}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(b, &s)
	if s.Users == nil {
		s.Users = make(map[string]user)
	}
	return s, err
}

func writeState(dir string, s state) error {
	f, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(s)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err := errors.Join(err, closeErr); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, "state.json"))
}

func (u user) carrier() string {
	if u.Carrier == "vyandex" {
		return "vyandex"
	}
	return "yandex"
}

func (u user) link() (string, error) {
	transports := []share.Transport{{Type: u.carrier(), URL: u.Document, Priority: 100}}
	if u.Direct != "" {
		transports = append(transports, share.Transport{Type: "direct", Dial: u.Direct, Priority: 1})
	}
	r := share.Make(share.Config{
		Name: "OpenFlux " + u.ID, Negotiate: u.carrier() != "vyandex" || u.Direct != "", Secret: u.Secret, Context: u.Document,
		Transports: transports,
	})
	if r.Error != "" {
		return "", errors.New(r.Error)
	}
	return r.Link, nil
}

func resolveRules(ctx context.Context, input string) ([]string, error) {
	lines := strings.Fields(input)
	if len(lines) > 100 {
		return nil, errors.New("Допускается до 100 записей")
	}
	var result []string
	for _, line := range lines {
		if p, err := netip.ParsePrefix(line); err == nil && p.Addr().Is4() {
			result = append(result, p.Masked().String())
			continue
		}
		if ip, err := netip.ParseAddr(line); err == nil && ip.Is4() {
			result = append(result, netip.PrefixFrom(ip, 32).String())
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(line), ".")
		if !domain.MatchString(host) {
			return nil, fmt.Errorf("Укажите домен, IPv4 или IPv4 CIDR вместо %q", line)
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host+".")
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("Не удалось получить IPv4 для %q", host)
		}
		for _, ip := range ips {
			result = append(result, netip.PrefixFrom(ip.Unmap(), 32).String())
		}
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}

type worker struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func (a *admin) stop(id string) {
	if w := a.workers[id]; w != nil {
		_ = w.cmd.Process.Kill()
		<-w.done
		delete(a.workers, id)
	}
}

func (a *admin) reconcile() {
	for id, u := range a.state.Users {
		if !u.Enabled || u.Document == "" {
			continue
		}
		if w := a.workers[id]; w != nil {
			select {
			case <-w.done:
				delete(a.workers, id)
			default:
				continue
			}
		}
		a.start(u)
	}
}

func (a *admin) start(u user) {
	// An unlinked file descriptor holds the immutable routing snapshot for this worker.
	f, err := os.CreateTemp(a.dir, ".rules-*")
	if err != nil {
		a.logger.Printf("exit %s: %v", u.ID, err)
		return
	}
	defer f.Close()
	if err := os.Remove(f.Name()); err != nil {
		a.logger.Printf("exit %s: %v", u.ID, err)
		return
	}
	if _, err = f.WriteString(strings.Join(slices.Concat(a.state.Prefixes, a.state.RoutingPolicy), "\n")); err != nil {
		a.logger.Printf("exit %s: %v", u.ID, err)
		return
	}
	cookieHash := tokenHash(u.Secret)
	cookiePath := filepath.Join(a.dir, "cookies-"+u.ID+"-"+hex.EncodeToString(cookieHash[:12])+".json")
	args := []string{
		"--cookie-store=" + cookiePath,
		"--role=exit", "--mode=l4", "--transport=" + u.carrier(),
		"--url=" + u.Document, "--session-context=" + u.Document,
		"--encryption-key-file=/dev/stdin", "--exit-block-file=/proc/self/fd/3"}
	switch {
	case u.Direct != "":
		_, port, _ := net.SplitHostPort(u.Direct)
		args = append(args, "--negotiate", "--transports="+u.carrier()+":100,direct:1",
			"--"+u.carrier()+"-url="+u.Document, "--direct-listen=0.0.0.0:"+port)
	case u.carrier() == "yandex":
		args = append(args, "--negotiate", "--transports=yandex:100")
	}
	cmd := exec.Command(a.binary, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = slices.DeleteFunc(os.Environ(), func(s string) bool {
		return strings.HasPrefix(s, "OPENFLUX_ADMIN_PASSWORD=")
	})
	cmd.Stdin = strings.NewReader(u.Secret)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		a.logger.Printf("exit %s: %v", u.ID, err)
		return
	}
	w := &worker{cmd: cmd, done: make(chan struct{})}
	a.workers[u.ID] = w
	a.logger.Printf("exit %s: started (pid %d)", u.ID, cmd.Process.Pid)
	go func() {
		defer close(w.done)
		if err := cmd.Wait(); err != nil && cmd.ProcessState.ExitCode() >= 0 {
			a.logger.Printf("exit %s: %v", u.ID, err)
		}
	}()
}

func token() string {
	var b [32]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (a *admin) change(action, id, document, direct, carrier string) (user, error) {
	if !userID.MatchString(id) {
		return user{}, errors.New("Укажите ID вида T00012")
	}
	next := a.state
	next.Users = make(map[string]user, len(a.state.Users))
	for key, value := range a.state.Users {
		next.Users[key] = value
	}
	u, exists := next.Users[id]
	if action == "create" {
		if exists {
			return user{}, errors.New("Пользователь уже существует")
		}
		u = user{ID: id, Secret: token(), Enabled: true}
		if strings.TrimSpace(document) == "" {
			u.Carrier = "vyandex"
		}
		if strings.TrimSpace(document) != "" {
			doc, err := availableDocument(next, id, document)
			if err != nil {
				return user{}, err
			}
			u.Document = doc
		}

	} else {
		if !exists {
			return user{}, errors.New("Пользователь не найден")
		}
		switch action {
		case "link":
			if !u.Enabled {
				return user{}, errors.New("Пользователь отключён")
			}
			return u, nil
		case "document":
			doc, err := availableDocument(next, id, document)
			if err != nil {
				return user{}, err
			}
			if u.Document != "" && u.Document != doc {
				return user{}, errors.New("Документ уже привязан")
			}
			u.Document = doc
		case "carrier":
			if carrier != "vyandex" && carrier != "yandex" {
				return user{}, errors.New("Выберите yandex или vyandex")
			}
			u.Carrier = carrier
			if carrier == "vyandex" {
				u.Direct = ""
			}
		case "direct":
			direct = strings.TrimSpace(direct)
			if direct != "" {
				host, port, err := net.SplitHostPort(direct)
				n, numberErr := strconv.Atoi(port)
				if err != nil || numberErr != nil || n <= 1024 || n > 65535 ||
					(!domain.MatchString(strings.ToLower(host)) && net.ParseIP(host) == nil) {
					return user{}, errors.New("Укажите адрес Direct в формате домен:порт")
				}
				port = strconv.Itoa(n)
				direct = net.JoinHostPort(host, port)
				for _, other := range next.Users {
					_, otherPort, _ := net.SplitHostPort(other.Direct)
					if other.ID != id && otherPort == port {
						return user{}, errors.New("Этот порт Direct уже используется")
					}
				}
			}
			u.Direct = direct
		case "enable", "disable":
			u.Enabled = action == "enable"
		case "delete":
			u.Enabled = false
		default:
			return user{}, errors.New("Неизвестное действие")
		}
	}
	if action == "delete" {
		delete(next.Users, id)
	} else {
		next.Users[id] = u
	}
	if err := writeState(a.dir, next); err != nil {
		a.logger.Print(err)
		return user{}, errStorage
	}
	a.state = next
	if !u.Enabled || (action == "direct" || action == "carrier") {
		a.stop(id)
	}
	a.reconcile()
	return u, nil
}

var errStorage = errors.New("Не удалось сохранить настройки")

func tokenHash(s string) [32]byte { return sha256.Sum256([]byte(s)) }
func newCookieExpiry() time.Time  { return time.Now().Add(8 * time.Hour) }
