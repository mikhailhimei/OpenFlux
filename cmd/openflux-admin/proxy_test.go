//go:build linux

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestFormsBehindProxy(t *testing.T) {
	a := &admin{password: tokenHash("test-password"), sessions: make(map[string]time.Time)}
	handler := a.handler()
	csrf := regexp.MustCompile(`name="csrf" value="([a-f0-9]{64})"`)

	get := func(cookie *http.Cookie) (*http.Cookie, string) {
		t.Helper()
		req := httptest.NewRequest("GET", "http://internal:3000/", nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		match := csrf.FindStringSubmatch(res.Body.String())
		if res.Code != http.StatusOK || len(match) != 2 {
			t.Fatalf("GET %d without form token", res.Code)
		}
		if cookie == nil {
			cookies := res.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("expected one login cookie, got %d", len(cookies))
			}
			cookie = cookies[0]
		}
		return cookie, match[1]
	}
	post := func(cookie *http.Cookie, form url.Values, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("POST", "http://internal:3000/", strings.NewReader(form.Encode()))
		req.Header.Set("Origin", "https://admin.example.com")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("POST %s returned %d, want %d", form.Get("action"), res.Code, want)
		}
		return res
	}

	loginCookie, loginCSRF := get(nil)
	login := url.Values{"action": {"login"}, "password": {"test-password"}, "csrf": {loginCSRF}}
	post(nil, login, http.StatusForbidden)
	secondCookie, _ := get(nil)
	post(secondCookie, login, http.StatusForbidden)
	response := post(loginCookie, login, http.StatusSeeOther)
	session := response.Result().Cookies()[0]
	_, sessionCSRF := get(session)
	post(session, url.Values{"action": {"logout"}, "csrf": {loginCSRF}}, http.StatusForbidden)
	post(session, url.Values{"action": {"logout"}, "csrf": {sessionCSRF}}, http.StatusSeeOther)
}
