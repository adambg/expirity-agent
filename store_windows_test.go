package main

import (
	"crypto/x509"
	"testing"
)

// Reads the public root certificates every Windows has.
func TestReadStore(t *testing.T) {
	certs, err := readStore("CurrentUser", "Root")
	if err != nil || len(certs) == 0 {
		t.Fatalf("%d certificates, %v", len(certs), err)
	}
	if _, err := x509.ParseCertificate(certs[0]); err != nil {
		t.Error(err)
	}
	if _, err := readStore("CurrentUser", "NoSuchExpirityStore"); err == nil {
		t.Error("a missing store was opened")
	}
}
