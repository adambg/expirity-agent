package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// maxTargets bounds what one agent checks, wherever the targets come from.
const maxTargets = 5000

// defaultServerPorts are the ports Expirity may ask for when none are listed
// locally: the usual TLS and STARTTLS ports.
var defaultServerPorts = []int{443, 465, 636, 993, 995, 8443, 21, 25, 110, 143, 389, 587}

// localTarget is a target from the configuration file.
type localTarget struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"` // default 443, or the protocol's with starttls
	SNI      string `yaml:"sni"`
	StartTLS string `yaml:"starttls"` // smtp, imap, pop3, ldap, ftp
}

// remoteTargets limits what Expirity may add. Without "allow" it may add nothing.
type remoteTargets struct {
	Allow []string `yaml:"allow"` // host names, "*.domain" or CIDR ranges
	Ports []int    `yaml:"ports"`

	names    []string
	prefixes []netip.Prefix
}

func (r *remoteTargets) compile() error {
	for _, entry := range r.Allow {
		e := normalHost(entry)
		if p, err := netip.ParsePrefix(e); err == nil {
			r.prefixes = append(r.prefixes, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			r.prefixes = append(r.prefixes, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		if !validHost(strings.TrimPrefix(e, "*.")) {
			return fmt.Errorf("serverTargets.allow: %q is not a host name, *.domain or CIDR range", entry)
		}
		r.names = append(r.names, e)
	}
	if len(r.Ports) == 0 {
		r.Ports = defaultServerPorts
	}
	for _, p := range r.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("serverTargets.ports: %d is not a port", p)
		}
	}
	return nil
}

// allows reports whether a target from the server is inside the local limits.
// A CIDR range matches targets given as an address only, never a name that
// happens to resolve into it: DNS answers can change between check and use.
func (r *remoteTargets) allows(host string, port int) bool {
	if !slices.Contains(r.Ports, port) {
		return false
	}
	host = normalHost(host)
	if addr, err := netip.ParseAddr(host); err == nil {
		return slices.ContainsFunc(r.prefixes, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) })
	}
	return slices.ContainsFunc(r.names, func(n string) bool {
		if suffix, ok := strings.CutPrefix(n, "*"); ok {
			return strings.HasSuffix(host, suffix)
		}
		return host == n
	})
}

func normalHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// validHost accepts the characters the server accepts in a host name.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	return strings.IndexFunc(h, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_:", r))
	}) < 0
}

func checkLocalTargets(list []localTarget) error {
	if len(list) > maxTargets {
		return fmt.Errorf("targets: more than %d entries", maxTargets)
	}
	for i := range list {
		t := &list[i]
		t.Host, t.SNI = normalHost(t.Host), normalHost(t.SNI)
		t.StartTLS = strings.ToLower(t.StartTLS)
		usual, known := startTLSPorts[t.StartTLS]
		if t.StartTLS != "" && !known {
			return errors.New("targets: entry " + strconv.Itoa(i+1) + " has an unknown starttls protocol")
		}
		if t.Port == 0 {
			t.Port = 443
			if known {
				t.Port = usual
			}
		}
		if !validHost(t.Host) || t.Port < 1 || t.Port > 65535 || (t.SNI != "" && !validHost(t.SNI)) {
			return errors.New("targets: entry " + strconv.Itoa(i+1) + " needs a valid host, port and sni")
		}
	}
	return nil
}

// targetKey identifies an endpoint, to report it once.
func targetKey(host string, port int, sni string) string {
	return host + " " + strconv.Itoa(port) + " " + sni
}

// networkTargets merges local targets with the server's, dropping duplicates and
// anything from the server that is not allowed locally.
func (a *agent) networkTargets() []source {
	var out []source
	seen := map[string]bool{}
	add := func(host string, port int, sni, protocol string) {
		key := targetKey(host, port, sni)
		if !seen[key] && len(out) < maxTargets {
			seen[key] = true
			out = append(out, source{Kind: "network", Host: host, Port: port, SNI: sni, StartTLS: protocol})
		}
	}
	for _, t := range a.cfg.Targets {
		add(t.Host, t.Port, t.SNI, t.StartTLS)
	}

	denied, unknown := 0, 0
	for _, t := range a.serverTargets {
		host, sni := normalHost(t.Host), normalHost(t.SNI)
		switch {
		case t.StartTLS != "" && startTLSPorts[t.StartTLS] == 0:
			unknown++
		case !validHost(host) || (sni != "" && !validHost(sni)) || !a.cfg.ServerTargets.allows(host, t.Port):
			denied++
		default:
			add(host, t.Port, sni, t.StartTLS)
		}
	}
	if denied > 0 {
		a.log.Warn("targets from Expirity are outside serverTargets in the local configuration and were skipped", "targets", denied)
	}
	if unknown > 0 {
		a.log.Warn("targets with a protocol this version does not know were skipped; upgrade the agent", "targets", unknown)
	}
	return out
}
