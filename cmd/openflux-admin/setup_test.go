//go:build linux

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/p1neappleXpress/OpenFlux/share"
)

func TestManagedDocumentBinding(t *testing.T) {
	a := &admin{dir: t.TempDir(), binary: "/bin/true",
		logger: log.New(io.Discard, "", 0), workers: make(map[string]*worker)}
	a.state.Users = make(map[string]user)
	u, err := a.change("create", "T00012", "", "", "")
	if err != nil || u.Document != "" || len(a.workers) != 0 {
		t.Fatalf("expected pending profile, got doc=%q err=%v", u.Document, err)
	}
	link, err := a.profileLink(u, "")
	if err != nil || !strings.HasPrefix(link, "openflux://setup/") {
		t.Fatalf("expected setup link, error=%v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "openflux://setup/"))
	var invite map[string]string
	if err != nil || json.Unmarshal(raw, &invite) != nil {
		t.Fatal("invalid invite")
	}
	if _, present := invite["origin"]; present {
		t.Fatal("origin unexpectedly present")
	}
	a.publicURL = "https://admin.example"
	withOrigin, err := a.profileLink(u, "")
	if err != nil || withOrigin == link {
		t.Fatal("configured origin was not included")
	}
	a.publicURL = ""

	post := func(id, doc, token string) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(request{ID: id, Document: doc})
		r := httptest.NewRequest(http.MethodPost, "/api/setup/document", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		return w
	}
	doc := "https://docs.yandex.ru/edit/d/test"
	if w := post("T00012", doc, "bad"); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := post("T00012", doc, invite["token"])
	var result map[string]string
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatal(w.Code)
	}
	config := share.Read(result["url"])
	if config.Error != "" || config.Config.Transports[0].URL != doc || config.Config.Transports[0].Type != "vyandex" {
		t.Fatal("wrong managed profile")
	}
	if w := post("T00012", doc, invite["token"]); w.Code != 200 {
		t.Fatal("retry failed", w.Code)
	}
	if w := post("T00012", doc+"-other", invite["token"]); w.Code != 400 {
		t.Fatal("unexpected reassignment", w.Code)
	}
	for id := range a.workers {
		a.stop(id)
	}
}

func TestRequestSetupOrigin(t *testing.T) {
	r := httptest.NewRequest("POST", "http://admin:3000/", nil)
	r.Header.Set("Origin", "https://vpn.example:8443")
	if got := requestSetupOrigin(r, true); got != "https://vpn.example:8443" {
		t.Fatal(got)
	}
	if got := requestSetupOrigin(r, false); got != "http://admin:3000" {
		t.Fatal(got)
	}
	r.Header.Set("Origin", "http://vpn.example")
	if got := requestSetupOrigin(r, true); got != "http://vpn.example" {
		t.Fatal(got)
	}
	r = httptest.NewRequest("POST", "https://vpn.example/api/users", nil)
	if got := requestSetupOrigin(r, false); got != "https://vpn.example" {
		t.Fatal(got)
	}
}

func TestHTTPSetupDoesNotSendTokenOrProfileInPlaintext(t *testing.T) {
	a := &admin{dir: t.TempDir(), binary: "/bin/true",
		logger: log.New(io.Discard, "", 0), workers: make(map[string]*worker)}
	a.state.Users = make(map[string]user)
	u, err := a.change("create", "T00012", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(u.setupToken())
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	doc := "https://docs.yandex.ru/edit/d/test"
	msg := gcm.Seal(nonce, nonce, []byte(doc), []byte("setup-request:"+u.ID))
	msg[len(msg)-1] ^= 1
	post := func(msg []byte) (*httptest.ResponseRecorder, string) {
		sealed := base64.RawURLEncoding.EncodeToString(msg)
		data, _ := json.Marshal(map[string]string{"id": u.ID, "sealed": sealed})
		req := httptest.NewRequest("POST", "http://203.0.113.1:3000/api/setup/document", strings.NewReader(string(data)))
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, req)
		return w, sealed
	}
	if w, _ := post(msg); w.Code != 401 {
		t.Fatal("tampering accepted", w.Code)
	}
	msg[len(msg)-1] ^= 1
	w, request := post(msg)
	if w.Code != 200 || strings.Contains(w.Body.String(), "openflux://") {
		t.Fatal("invalid encrypted response", w.Code)
	}
	var response map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(response["sealed"])
	if err != nil || len(raw) < gcm.NonceSize() {
		t.Fatal("missing encrypted profile")
	}
	link, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte("setup-response:"+u.ID+":"+request))
	result := share.Read(string(link))
	if err != nil || result.Error != "" || result.Config.Transports[0].URL != doc {
		t.Fatal("wrong provisioned profile", err)
	}
	for id := range a.workers {
		a.stop(id)
	}
}
