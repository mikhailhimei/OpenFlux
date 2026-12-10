//go:build linux

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func setupOrigin(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("OPENFLUX_PUBLIC_URL must be an HTTPS origin")
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

func (u user) setupToken() string {
	mac := hmac.New(sha256.New, []byte(u.Secret))
	mac.Write([]byte("openflux document setup v1:" + u.ID))
	return hex.EncodeToString(mac.Sum(nil))
}

// Browser forms are authenticated and CSRF-checked before they reach this
// helper. Origin preserves the public URL even when a reverse proxy rewrites Host.
func requestSetupOrigin(r *http.Request, browserForm bool) string {
	if browserForm {
		if origin, _ := setupOrigin(r.Header.Get("Origin")); origin != "" {
			return origin
		}
	}
	if r.TLS != nil {
		origin, _ := setupOrigin("https://" + r.Host)
		return origin
	}
	return ""
}

func (a *admin) profileLink(u user, inferredOrigin string) (string, error) {
	if u.Document != "" {
		return u.link()
	}
	payload := map[string]string{"id": u.ID, "token": u.setupToken()}
	if a.publicURL != "" {
		payload["origin"] = a.publicURL
	} else if inferredOrigin != "" {
		payload["origin"] = inferredOrigin
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return "openflux://setup/" + base64.RawURLEncoding.EncodeToString(data), nil
}

func (a *admin) bindDocument(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		jsonError(w, http.StatusBadRequest, "Некорректный JSON")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := a.state.Users[req.ID]
	if !ok || !u.Enabled ||
		!hmac.Equal([]byte(r.Header.Get("Authorization")), []byte("Bearer "+u.setupToken())) {
		jsonError(w, http.StatusUnauthorized, "Ссылка настройки недействительна")
		return
	}
	u, err := a.change("document", u.ID, req.Document, "", "")
	if err != nil {
		jsonError(w, errorStatus(err), err.Error())
		return
	}
	link, err := u.link()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Не удалось создать профиль")
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"url": link})
}
