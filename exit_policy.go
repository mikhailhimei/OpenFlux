package main

import (
	"net/netip"
	"os"
	"strings"
)

func readExitPolicy(path string) (func(netip.Addr) bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	for _, entry := range strings.Fields(string(data)) {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, prefix)
	}
	return func(addr netip.Addr) bool {
		if !addr.IsGlobalUnicast() || addr.IsPrivate() {
			return false
		}
		for _, prefix := range prefixes {
			if prefix.Contains(addr) {
				return false
			}
		}
		return true
	}, nil
}
