package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// splitStore reads a name such as LocalMachine\My.
func splitStore(s string) (location, name string, err error) {
	location, name, ok := strings.Cut(s, `\`)
	switch {
	case strings.EqualFold(location, "LocalMachine"):
		location = "LocalMachine"
	case strings.EqualFold(location, "CurrentUser"):
		location = "CurrentUser"
	default:
		ok = false
	}
	if !ok || name == "" || strings.Contains(name, `\`) {
		return "", "", fmt.Errorf(`stores: %q is not LocalMachine\<name> or CurrentUser\<name>`, s)
	}
	return location, name, nil
}

// checkStoreNames validates the configured stores and tidies their spelling.
func checkStoreNames(stores []string) error {
	if len(stores) > 0 && !storesSupported {
		return errors.New("stores: certificate stores are available on Windows only")
	}
	for i, s := range stores {
		location, name, err := splitStore(s)
		if err != nil {
			return err
		}
		stores[i] = location + `\` + name
	}
	return nil
}

// checkStores reports the certificates of the configured Windows stores.
func (a *agent) checkStores(ctx context.Context) []item {
	var items []item
	for _, store := range a.cfg.Stores {
		if ctx.Err() != nil {
			return nil
		}
		location, name, _ := splitStore(store) // checked by loadConfig
		raw, err := readStore(location, name)
		if err != nil {
			a.log.Error("could not read the certificate store", "store", store, "error", err)
			continue
		}
		var certs []*x509.Certificate
		for _, der := range raw {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				a.log.Debug("skipped an unreadable certificate", "store", store, "error", err)
				continue
			}
			certs = append(certs, c)
		}
		items = append(items, a.storeItems(store, certs, time.Now())...)
	}
	if len(items) > maxTargets {
		a.log.Warn("too many certificates in the stores, the rest are skipped", "limit", maxTargets)
		items = items[:maxTargets]
	}
	return items
}

// storeItems identifies a certificate by store and subject name, so that a
// renewal continues the same entry. Of several with one name, the most recently
// issued is reported.
func (a *agent) storeItems(store string, certs []*x509.Certificate, now time.Time) []item {
	newest := map[string]*x509.Certificate{}
	for _, c := range certs {
		name := certName(c)
		old := newest[name]
		if old == nil || c.NotBefore.After(old.NotBefore) ||
			(c.NotBefore.Equal(old.NotBefore) && c.NotAfter.After(old.NotAfter)) {
			newest[name] = c
		}
	}
	names := make([]string, 0, len(newest))
	for name := range newest {
		names = append(names, name)
	}
	slices.Sort(names)

	items := make([]item, len(names))
	for i, name := range names {
		items[i] = item{
			Source:      source{Kind: "store", Location: clip(store+`\`+name, 512)},
			Certificate: describe([]*x509.Certificate{newest[name]}, "", a.cfg.roots, now),
		}
	}
	return items
}

func certName(c *x509.Certificate) string {
	name := c.Subject.CommonName
	switch {
	case name != "":
	case len(c.DNSNames) > 0:
		name = c.DNSNames[0]
	case len(c.IPAddresses) > 0:
		name = c.IPAddresses[0].String()
	default:
		sum := sha256.Sum256(c.Raw)
		name = hex.EncodeToString(sum[:8])
	}
	// The server refuses control characters in a location.
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return -1
		}
		return r
	}, name)
}
