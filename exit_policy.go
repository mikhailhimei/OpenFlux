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
	type rule struct {
		prefix netip.Prefix
		allow  bool
	}
	var ordered []rule
	for _, entry := range strings.Fields(string(data)) {
		if entry[0] == '+' || entry[0] == '-' {
			prefix, err := netip.ParsePrefix(entry[1:])
			if err != nil {
				return nil, err
			}
			ordered = append(ordered, rule{prefix, entry[0] == '+'})
			continue
		}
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
		for _, rule := range ordered {
			if rule.prefix.Contains(addr) {
				return rule.allow
			}
		}
		return true
	}, nil
}
