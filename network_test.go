package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type issued struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// issue makes a certificate signed by parent, or self-signed when parent is nil.
func issue(t *testing.T, parent *issued, cn string, isCA bool, from, to time.Duration, sans ...string) issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn, Organization: []string{"Test Org"}},
		NotBefore: time.Now().Add(from), NotAfter: time.Now().Add(to),
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}
	signer := issued{tmpl, key}
	if parent != nil {
		signer = *parent
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer.cert, &key.PublicKey, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issued{cert, key}
}

// serve answers TLS handshakes with the certificate and returns the port.
func serve(t *testing.T, c issued, sni *[]string) int {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if sni != nil {
				*sni = append(*sni, h.ServerName)
			}
			return &tls.Certificate{Certificate: [][]byte{c.cert.Raw}, PrivateKey: c.key}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = conn.(*tls.Conn).Handshake(); conn.Close() }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func caFile(t *testing.T, ca issued) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.ToSlash(path)
}

const day = 24 * time.Hour

func TestVerdicts(t *testing.T) {
	ca := issue(t, nil, "Corp CA", true, -day, 1000*day)
	other := issue(t, nil, "Unknown CA", true, -day, 1000*day)
	cases := []struct {
		name   string
		cert   issued
		sni    string
		reason string
	}{
		{"trusted", issue(t, &ca, "a", false, -day, 90*day, "a.corp.test"), "a.corp.test", ""},
		{"expired but otherwise trusted", issue(t, &ca, "a", false, -90*day, -time.Hour, "a.corp.test"), "a.corp.test", ""},
		{"not yet valid", issue(t, &ca, "a", false, day, 90*day, "a.corp.test"), "a.corp.test", reasonNotYetValid},
		{"wrong name", issue(t, &ca, "a", false, -day, 90*day, "b.corp.test"), "a.corp.test", reasonHostnameMismatch},
		{"self-signed", issue(t, nil, "a", false, -day, 90*day, "a.corp.test"), "a.corp.test", reasonSelfSigned},
		{"unknown issuer", issue(t, &other, "a", false, -day, 90*day, "a.corp.test"), "a.corp.test", reasonUntrustedChain},
		{"by address", issue(t, &ca, "a", false, -day, 90*day, "127.0.0.1"), "", ""},
	}
	bundle := caFile(t, ca)
	for _, c := range cases {
		port := serve(t, c.cert, nil)
		a := agentWith(t, "caBundle: "+bundle+"\ntargets:\n  - host: 127.0.0.1\n    port: "+strconv.Itoa(port)+"\n    sni: \""+c.sni+"\"\n")
		items := a.checkNetwork(context.Background())
		if len(items) != 1 || items[0].Certificate == nil {
			t.Fatalf("%s: %+v", c.name, items)
		}
		got := items[0].Certificate
		if got.TrustReason != c.reason || got.Trusted != (c.reason == "") {
			t.Errorf("%s: trusted %v, reason %q, want %q", c.name, got.Trusted, got.TrustReason, c.reason)
		}
	}
}

func TestDetailsAndSNI(t *testing.T) {
	ca := issue(t, nil, "Corp CA", true, -day, 1000*day)
	c := issue(t, &ca, "a", false, -day, 90*day, "a.corp.test", "10.1.2.3")
	var sni []string
	port := serve(t, c, &sni)
	a := agentWith(t, "targets:\n  - {host: 127.0.0.1, port: "+strconv.Itoa(port)+", sni: A.corp.test}\n")
	got := a.checkNetwork(context.Background())[0].Certificate
	if len(got.Fingerprint) != 64 || got.Issuer != "Corp CA" || got.IssuerOrg != "Test Org" ||
		got.KeyAlgo != "ECDSA" || got.KeyBits != 256 || !slices.Equal(got.SANs, []string{"a.corp.test", "10.1.2.3"}) {
		t.Fatalf("%+v", got)
	}
	// Without the CA bundle the private CA is unknown.
	if got.Trusted || got.TrustReason != reasonUntrustedChain || !slices.Equal(sni, []string{"a.corp.test"}) {
		t.Fatalf("reason %q, sni %v", got.TrustReason, sni)
	}
}

func TestUnreachableIsAFailure(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	a := agentWith(t, "targets:\n  - {host: 127.0.0.1, port: "+strconv.Itoa(port)+"}\n")
	got := a.checkNetwork(context.Background())[0]
	if !got.Failed || got.Certificate != nil || got.FailureReason != "connection refused" {
		t.Fatalf("%+v", got)
	}
}

func TestServerTargetsAreLimitedLocally(t *testing.T) {
	a := agentWith(t, `
targets:
  - host: local.test
serverTargets:
  allow: ["*.corp.test", vpn.other.test, 10.0.0.0/8]
`)
	a.serverTargets = []target{
		{Host: "web.corp.test", Port: 443},
		{Host: "WEB.corp.test.", Port: 443}, // duplicate
		{Host: "deep.web.corp.test", Port: 8443},
		{Host: "vpn.other.test", Port: 636},
		{Host: "10.9.8.7", Port: 443},
		{Host: "local.test", Port: 443},    // not allowed, but already local
		{Host: "corp.test", Port: 443},     // the wildcard does not cover the apex
		{Host: "evilcorp.test", Port: 443}, // no suffix match without the dot
		{Host: "web.corp.test", Port: 22},  // port
		{Host: "192.168.1.1", Port: 443},   // range
		{Host: "mail.corp.test", Port: 25, StartTLS: "smtp"},
		{Host: "news.corp.test", Port: 443, StartTLS: "nntp"},         // unknown protocol
		{Host: "web.corp.test/x", Port: 443},                          // not a host
		{Host: "web.corp.test", Port: 443, SNI: "bad name.corp.test"}, // not an sni
	}
	var got []string
	for _, s := range a.networkTargets() {
		got = append(got, s.Host+":"+strconv.Itoa(s.Port))
	}
	want := []string{"local.test:443", "web.corp.test:443", "deep.web.corp.test:8443", "vpn.other.test:636", "10.9.8.7:443", "mail.corp.test:25"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}

	// Without an allowlist the server can add nothing.
	a = agentWith(t, "")
	a.serverTargets = []target{{Host: "web.corp.test", Port: 443}}
	if n := len(a.networkTargets()); n != 0 {
		t.Fatalf("%d targets", n)
	}
}

// A target added by the server is checked in the same cycle, so "once" sees it.
func TestCycleChecksServerTargets(t *testing.T) {
	port := serve(t, issue(t, nil, "a", false, -day, 90*day, "127.0.0.1"), nil)
	f := &fake{answer: func(_ int, w http.ResponseWriter, _ report) bool {
		io.WriteString(w, `{"ok":true,"config":{"intervalSeconds":3600,"targets":[{"host":"127.0.0.1","port":`+strconv.Itoa(port)+`}]}}`)
		return true
	}}
	a, _ := newTestAgent(t, f, "serverTargets:\n  allow: [127.0.0.1]\n  ports: ["+strconv.Itoa(port)+"]\n")
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.reports) != 2 || len(f.reports[0].Certificates) != 0 || len(f.reports[1].Certificates) != 1 ||
		f.reports[1].Certificates[0].Certificate.TrustReason != reasonSelfSigned {
		t.Fatalf("%+v", f.reports)
	}
}

func TestBadTargetConfig(t *testing.T) {
	bad := []string{
		"targets:\n  - port: 443\n",
		"targets:\n  - {host: a.test, port: 70000}\n",
		"targets:\n  - {host: \"a test\"}\n",
		"targets:\n  - {host: a.test, starttls: gopher}\n",
		"serverTargets:\n  allow: [\"*\"]\n",
		"serverTargets:\n  ports: [0]\n",
		"caBundle: missing.pem\n",
	}
	for _, y := range bad {
		if _, err := loadConfig(writeConfig(t, y)); err == nil {
			t.Errorf("accepted %q", y)
		}
	}
	empty := writeConfig(t, "not a certificate")
	if _, err := loadConfig(writeConfig(t, "caBundle: "+filepath.ToSlash(empty)+"\n")); err == nil || !strings.Contains(err.Error(), "caBundle") {
		t.Errorf("empty bundle: %v", err)
	}
}

func agentWith(t *testing.T, yaml string) *agent {
	t.Helper()
	cfg, err := loadConfig(writeConfig(t, yaml))
	if err != nil {
		t.Fatal(err)
	}
	return newAgent(cfg, newClient(cfg), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// networkTargets is the merged list without the counts of skipped ones.
func (a *agent) networkTargets() []source {
	out, _, _ := a.mergeTargets()
	return out
}
