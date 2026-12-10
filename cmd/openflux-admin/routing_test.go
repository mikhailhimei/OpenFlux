//go:build linux

package main

import (
	"bytes"
	"encoding/hex"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRoutingPreviewAndApply(t *testing.T) {
	const raw = `[
	 {"type":"field","inboundTag":["api"],"outboundTag":"api"},
	 {"type":"field","ip":["geoip:private"],"outboundTag":"blocked"},
	 {"type":"field","protocol":["bittorrent"],"outboundTag":"blocked"},
	 {"type":"field","domain":["geosite:category-ru"],"outboundTag":"blocked"},
	 {"type":"field","ip":["8.8.8.8"],"outboundTag":"direct"},
	 {"type":"field","ip":["8.8.8.0/24"],"outboundTag":"blocked"},
	 {"type":"field","ip":["1.1.1.1"],"enabled":false,"outboundTag":"blocked"},
	 {"type":"field","ip":["1.2.3.4"],"port":"8080","outboundTag":"blocked"}
	]`
	sess := token()
	a := &admin{dir: t.TempDir(), sessions: map[string]time.Time{sess: time.Now().Add(time.Hour)}}
	post := func(action string) *httptest.ResponseRecorder {
		t.Helper()
		hash := tokenHash("openflux form:" + sess)
		form := url.Values{"action": {action}, "routing_json": {raw}, "csrf": {hex.EncodeToString(hash[:])}}
		r := httptest.NewRequest(http.MethodPost, "/?tab=routing", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: "openflux_admin", Value: sess})
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		return w
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	hash := tokenHash("openflux form:" + sess)
	if err := writer.WriteField("csrf", hex.EncodeToString(hash[:])); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("action", "routing-preview"); err != nil {
		t.Fatal(err)
	}
	file, err := writer.CreateFormFile("routing_file", "routing.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/?tab=routing", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: "openflux_admin", Value: sess})
	preview := httptest.NewRecorder()
	a.handler().ServeHTTP(preview, req)
	if preview.Code != 200 || !strings.Contains(preview.Body.String(), "Не применяется") || a.state.RoutingJSON != "" {
		t.Fatal("invalid preview or preview changed state", preview.Code)
	}
	if apply := post("routing-json"); apply.Code != 303 {
		t.Fatal("apply failed", apply.Code)
	}
	if got := strings.Join(a.state.RoutingPolicy, "\n"); got != "+8.8.8.8/32\n-8.8.8.0/24" {
		t.Fatal("incorrect effective rules", got)
	}
}
