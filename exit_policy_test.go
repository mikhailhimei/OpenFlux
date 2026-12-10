package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestExitPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deny")
	if err := os.WriteFile(path, []byte("8.8.8.8/32\n203.0.113.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	allow, err := readExitPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"8.8.8.8", "203.0.113.42", "127.0.0.1", "169.254.169.254", "172.17.0.1", "100.64.0.1", "224.0.0.1"} {
		if allow(netip.MustParseAddr(ip)) {
			t.Errorf("blocked address %s was accepted", ip)
		}
	}
	if !allow(netip.MustParseAddr("8.8.4.4")) {
		t.Error("public address outside deny list was blocked")
	}
	if err := os.WriteFile(path, []byte("example.com"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readExitPolicy(path); err == nil {
		t.Fatal("invalid policy was accepted")
	}
}
