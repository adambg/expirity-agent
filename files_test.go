package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func pemOf(certs ...issued) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})...)
	}
	return out
}

func keyPEM(t *testing.T, c issued) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func TestFiles(t *testing.T) {
	day := 24 * time.Hour
	ca := issue(t, nil, "Corp CA", true, -day, 100*day)
	web := issue(t, &ca, "web.corp.test", false, -day, 30*day, "web.corp.test")
	old := issue(t, &ca, "old.corp.test", false, -60*day, -day, "old.corp.test")

	dir := t.TempDir()
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The CA comes first and a key sits in the same file.
	write("bundle.pem", append(append(pemOf(ca), keyPEM(t, web)...), pemOf(web)...))
	write("old.crt", old.cert.Raw) // DER
	write("ca.pem", pemOf(ca))
	write("web.key", keyPEM(t, web))
	write("corp-ca.pem", pemOf(ca))

	a := agentWith(t, "caBundle: "+filepath.ToSlash(filepath.Join(dir, "corp-ca.pem"))+`
files:
  - `+filepath.ToSlash(filepath.Join(dir, "bundle.pem"))+`
  - `+filepath.ToSlash(filepath.Join(dir, "old.*"))+`
  - `+filepath.ToSlash(filepath.Join(dir, "ca.pem"))+`
  - `+filepath.ToSlash(filepath.Join(dir, "web.*"))+`
  - `+filepath.ToSlash(filepath.Join(dir, "bundle.pem"))+`
  - `+filepath.ToSlash(filepath.Join(dir, "gone.pem"))+`
`)
	got := map[string]item{}
	items := a.checkFiles(context.Background())
	for _, it := range items {
		got[filepath.Base(it.Source.Location)] = it
		if it.Source.Kind != "file" || it.Source.Host != "" {
			t.Errorf("source = %+v", it.Source)
		}
	}
	// web.key is skipped as a pattern match; bundle.pem, listed twice, counts once.
	if len(items) != 4 {
		t.Fatalf("items = %+v", items)
	}
	for name, sans := range map[string]string{"bundle.pem": "web.corp.test", "old.crt": "old.corp.test"} {
		c := got[name].Certificate
		if c == nil || len(c.SANs) != 1 || c.SANs[0] != sans || !c.Trusted {
			t.Errorf("%s = %+v", name, c)
		}
	}
	if c := got["ca.pem"].Certificate; c == nil || !c.Trusted {
		t.Errorf("ca.pem = %+v", c)
	}
	if it := got["gone.pem"]; !it.Failed || it.FailureReason != "file not found" {
		t.Errorf("gone.pem = %+v", it)
	}
}

func TestNamedFileWithoutCertificate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "web.key")
	ca := issue(t, nil, "Corp CA", true, -time.Hour, time.Hour)
	if err := os.WriteFile(path, keyPEM(t, ca), 0o600); err != nil {
		t.Fatal(err)
	}
	a := agentWith(t, "files: ["+filepath.ToSlash(path)+"]\n")
	items := a.checkFiles(context.Background())
	if len(items) != 1 || !items[0].Failed || items[0].FailureReason != "no certificate in the file" {
		t.Fatalf("items = %+v", items)
	}
}

func TestStoreItemsFollowARenewal(t *testing.T) {
	day := 24 * time.Hour
	before := issue(t, nil, "web.corp.test", false, -300*day, 30*day)
	after := issue(t, nil, "web.corp.test", false, -day, 10*day) // shorter, still the newer one
	other := issue(t, nil, "dc1.corp.test", false, -day, 90*day)

	a := agentWith(t, "")
	items := a.storeItems(`LocalMachine\My`, []*x509.Certificate{after.cert, before.cert, other.cert}, time.Now())
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	web := items[1]
	if web.Source.Location != `LocalMachine\My\web.corp.test` || web.Source.Kind != "store" {
		t.Errorf("source = %+v", web.Source)
	}
	if !web.Certificate.NotAfter.Equal(after.cert.NotAfter) || web.Certificate.TrustReason != reasonSelfSigned {
		t.Errorf("certificate = %+v", web.Certificate)
	}
}

func TestStoreNames(t *testing.T) {
	for _, bad := range []string{"My", `Machine\My`, `LocalMachine\`, `LocalMachine\a\b`} {
		if _, _, err := splitStore(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	location, name, err := splitStore(`localmachine\My`)
	if err != nil || location != "LocalMachine" || name != "My" {
		t.Errorf("= %q %q %v", location, name, err)
	}
	err = checkStoreNames([]string{`CurrentUser\My`})
	if (err == nil) != (runtime.GOOS == "windows") {
		t.Errorf("on %s: %v", runtime.GOOS, err)
	}
}
