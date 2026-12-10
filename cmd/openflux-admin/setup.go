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

func (a *admin) profileLink(u user) (string, error) {
	if u.Document != "" {
		return u.link()
	}
	if a.publicURL == "" {
		return "", nil
	}
	data, err := json.Marshal(map[string]string{"origin": a.publicURL, "id": u.ID, "token": u.setupToken()})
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
	if a.publicURL == "" || !ok || !u.Enabled ||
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
