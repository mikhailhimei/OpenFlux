//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

type routingRow struct {
	Number                int
	Match, Action, Status string
}

func readRoutingJSON(raw string) ([]routingRow, []string, error) {
	var rules []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &rules); err != nil || rules == nil {
		return nil, nil, fmt.Errorf("Загрузите JSON-массив правил маршрутизации")
	}
	if len(rules) > 500 {
		return nil, nil, fmt.Errorf("Допускается до 500 правил")
	}
	var rows []routingRow
	var policy []string
	for index, rule := range rules {
		var r struct {
			Type                             string
			Enabled                          *bool
			IP, Domain, Protocol, InboundTag []string
			OutboundTag                      string
		}
		data, _ := json.Marshal(rule)
		if rule == nil || json.Unmarshal(data, &r) != nil {
			return nil, nil, fmt.Errorf("Некорректные поля правила %d", index+1)
		}
		row := routingRow{Number: index + 1, Action: r.OutboundTag}
		var match []string
		for _, field := range []struct {
			name   string
			values []string
		}{
			{"IP", r.IP}, {"Домены", r.Domain}, {"Протоколы", r.Protocol}, {"Входы", r.InboundTag},
		} {
			if len(field.values) > 0 {
				match = append(match, field.name+": "+strings.Join(field.values, ", "))
			}
		}
		var extra []string
		for field := range rule {
			switch field {
			case "type", "enabled", "outboundTag", "ip", "domain", "protocol", "inboundTag", "ruleTag":
			default:
				extra = append(extra, field)
			}
		}
		sort.Strings(extra)
		if len(extra) > 0 {
			match = append(match, "Поля: "+strings.Join(extra, ", "))
		}
		row.Match = strings.Join(match, " · ")
		switch r.OutboundTag {
		case "blocked":
			row.Action = "Блокировать"
		case "direct":
			row.Action = "Пропустить"
		case "api":
			row.Action = "API Xray"
		}
		switch {
		case r.Enabled != nil && !*r.Enabled:
			row.Status = "Выключено в JSON"
		case r.OutboundTag == "api":
			row.Status = "Служебное правило Xray, не влияет на трафик OpenFlux"
		case r.Type != "field" || len(extra) != 0 || (r.OutboundTag != "blocked" && r.OutboundTag != "direct"):
			row.Status = "Не применяется: тип, поля или исходящее направление Xray"
		case len(r.Domain) != 0 || len(r.Protocol) != 0 || len(r.InboundTag) != 0:
			row.Status = "Не применяется: OpenFlux L4 не сопоставляет домен, протокол приложения или вход Xray"
		case len(r.IP) == 0:
			row.Status = "Не применяется: нужен список IPv4-адресов или подсетей"
		default:
			prefixes, private, ok := routingPrefixes(r.IP)
			switch {
			case !ok:
				row.Status = "Не применяется: поддерживаются IPv4, IPv4 CIDR и geoip:private"
			case private && len(prefixes) == 0:
				row.Status = "Локальные и частные адреса блокируются базовой политикой"
			default:
				sign := "-"
				if r.OutboundTag == "direct" {
					sign = "+"
				}
				for _, p := range prefixes {
					policy = append(policy, sign+p)
				}
				row.Status = "Применимо к IPv4"
				if private {
					row.Status += ". Частные адреса блокируются базовой политикой"
				}
			}
		}
		rows = append(rows, row)
	}
	return rows, policy, nil
}

func routingPrefixes(entries []string) ([]string, bool, bool) {
	var prefixes []string
	var private bool
	for _, entry := range entries {
		if entry == "geoip:private" {
			private = true
			continue
		}
		if p, err := netip.ParsePrefix(entry); err == nil && p.Addr().Is4() {
			prefixes = append(prefixes, p.Masked().String())
		} else if ip, err := netip.ParseAddr(entry); err == nil && ip.Is4() {
			prefixes = append(prefixes, netip.PrefixFrom(ip, 32).String())
		} else {
			return nil, false, false
		}
	}
	return prefixes, private, true
}
