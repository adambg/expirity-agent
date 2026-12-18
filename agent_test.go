package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testToken = "expa_test_token_0000000000000000"

func writeConfig(t *testing.T, yaml string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// fake is an ingest server that records reports and answers from a script.
type fake struct {
	reports []report
	tokens  []string
	answer  func(n int, w http.ResponseWriter, r report) bool // false = default 200
}

func newTestAgent(t *testing.T, f *fake, extra string) (*agent, *[]time.Duration) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != reportPath || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var rep report
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			t.Error(err)
		}
		f.reports = append(f.reports, rep)
		f.tokens = append(f.tokens, r.Header.Get("Authorization"))
		if f.answer != nil && f.answer(len(f.reports), w, rep) {
			return
		}
		ok(w, 3600)
	}))
	t.Cleanup(srv.Close)
	t.Setenv(tokenEnv, testToken)
	cfg, err := loadConfig(writeConfig(t, "server:\n  url: "+srv.URL+"\n"+extra))
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(cfg)
	var waits []time.Duration
	c.wait = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	return newAgent(cfg, c, slog.New(slog.NewTextHandler(io.Discard, nil))), &waits
}

func ok(w http.ResponseWriter, interval int) {
	io.WriteString(w, `{"ok":true,"accepted":0,"config":{"intervalSeconds":`+strconv.Itoa(interval)+`,"targets":[]}}`)
}

func fail(w http.ResponseWriter, status int, code string) bool {
	w.WriteHeader(status)
	io.WriteString(w, `{"error":{"code":"`+code+`","message":"m"}}`)
	return true
}

func TestHeartbeat(t *testing.T) {
	f := &fake{}
	a, _ := newTestAgent(t, f, "hostname: lab1\n")
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.reports) != 1 || f.tokens[0] != "Bearer "+testToken {
		t.Fatalf("reports %d, tokens %v", len(f.reports), f.tokens)
	}
	got := f.reports[0]
	if got.Agent != (agentInfo{Version: version, Hostname: "lab1", IntervalSeconds: 3600}) || got.Certificates == nil {
		t.Fatalf("report %+v", got)
	}
}

func TestIntervalPrecedence(t *testing.T) {
	answer := func(_ int, w http.ResponseWriter, _ report) bool { ok(w, 7200); return true }

	f := &fake{answer: answer}
	a, _ := newTestAgent(t, f, "")
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The server's value applies, and is reported at once.
	if a.interval() != 2*time.Hour || len(f.reports) != 2 || f.reports[1].Agent.IntervalSeconds != 7200 {
		t.Fatalf("interval %s, reports %+v", a.interval(), f.reports)
	}

	f = &fake{answer: answer}
	a, _ = newTestAgent(t, f, "interval: 10m\n")
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.interval() != 10*time.Minute || len(f.reports) != 1 {
		t.Fatalf("local interval lost: %s, %d reports", a.interval(), len(f.reports))
	}
}

func TestRetries(t *testing.T) {
	cases := []struct {
		status   int
		requests int
		ok       bool
	}{{429, 2, true}, {500, 2, true}, {502, 2, true}, {400, 1, false}, {401, 1, false}, {403, 1, false}}
	for _, c := range cases {
		f := &fake{answer: func(n int, w http.ResponseWriter, _ report) bool {
			if n > 1 {
				return false
			}
			w.Header().Set("Retry-After", "42")
			return fail(w, c.status, "x")
		}}
		a, waits := newTestAgent(t, f, "")
		err := a.cycle(context.Background())
		if (err == nil) != c.ok || len(f.reports) != c.requests {
			t.Errorf("%d: err %v, %d requests", c.status, err, len(f.reports))
		}
		if c.ok && (len(*waits) != 1 || (*waits)[0] != 42*time.Second) {
			t.Errorf("%d: waits %v", c.status, *waits)
		}
		if err != nil && strings.Contains(err.Error(), testToken) {
			t.Errorf("%d: the error holds the token", c.status)
		}
	}

	f := &fake{answer: func(_ int, w http.ResponseWriter, _ report) bool { return fail(w, 503, "internal") }}
	a, _ := newTestAgent(t, f, "")
	if a.cycle(context.Background()) == nil || len(f.reports) != maxAttempts {
		t.Errorf("gave up after %d requests", len(f.reports))
	}
}

func TestRedirectDoesNotCarryTheToken(t *testing.T) {
	f := &fake{answer: func(_ int, w http.ResponseWriter, _ report) bool {
		w.Header().Set("Location", "http://127.0.0.1:1/elsewhere")
		w.WriteHeader(http.StatusTemporaryRedirect)
		return true
	}}
	a, _ := newTestAgent(t, f, "")
	if a.cycle(context.Background()) == nil || len(f.reports) != 1 {
		t.Fatalf("redirect followed or accepted: %d requests", len(f.reports))
	}
}

func TestBatches(t *testing.T) {
	items := make([]item, 1201)
	for i := range items {
		items[i] = item{Source: source{Kind: "file", Location: strconv.Itoa(i)}, Failed: true}
	}
	var sizes []int
	for _, b := range batches(items) {
		sizes = append(sizes, len(b))
	}
	if len(sizes) != 3 || sizes[0] != 500 || sizes[2] != 201 {
		t.Fatalf("by count: %v", sizes)
	}

	big := make([]item, 40)
	for i := range big {
		big[i] = item{Source: source{Kind: "file", Location: strings.Repeat("a", 50_000)}, Failed: true}
	}
	total := 0
	for _, b := range batches(big) {
		data, _ := json.Marshal(b)
		if len(data) > maxBytesPerReport {
			t.Fatalf("batch of %d bytes", len(data))
		}
		total += len(b)
	}
	if total != len(big) {
		t.Fatalf("lost items: %d", total)
	}
}

func TestTooLargeIsSplit(t *testing.T) {
	f := &fake{answer: func(_ int, w http.ResponseWriter, r report) bool {
		if len(r.Certificates) > 1 {
			return fail(w, 413, "payload_too_large")
		}
		return false
	}}
	a, _ := newTestAgent(t, f, "")
	a.collect = append(a.collect, func(context.Context) []item {
		return []item{{Source: source{Kind: "file", Location: "a"}, Failed: true}, {Source: source{Kind: "file", Location: "b"}, Failed: true}}
	})
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.reports) != 3 || f.reports[2].Certificates[0].Source.Location != "b" {
		t.Fatalf("reports %+v", f.reports)
	}
}

func TestConfigIsStrict(t *testing.T) {
	bad := []string{
		"server:\n  url: http://console.example\n",
		"server:\n  url: https://user:pw@console.example\n",
		"server:\n  token: abc\n",
		"interval: 5s\n",
		"log:\n  level: loud\n",
		"log:\n  format: xml\n",
		"targets: []\n",
	}
	for _, y := range bad {
		if _, err := loadConfig(writeConfig(t, y)); err == nil {
			t.Errorf("accepted %q", y)
		}
	}
	c, err := loadConfig(writeConfig(t, ""))
	if err != nil || c.Server.URL != defaultURL || c.Log.Level != "info" {
		t.Fatalf("empty file: %v %+v", err, c)
	}
}

func TestExampleConfigLoads(t *testing.T) {
	if _, err := loadConfig("config.example.yaml"); err != nil {
		t.Fatal(err)
	}
}

func TestTokenFile(t *testing.T) {
	t.Setenv(tokenEnv, "")
	path := writeConfig(t, "server:\n  tokenFile: token\n")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.token(); err == nil {
		t.Fatal("missing file accepted")
	}
	os.WriteFile(filepath.Join(filepath.Dir(path), "token"), []byte(testToken+"\r\n"), 0o600)
	if got, err := cfg.token(); err != nil || got != testToken {
		t.Fatalf("%q %v", got, err)
	}
}

func TestCLI(t *testing.T) {
	var out, errOut strings.Builder
	if code := cli(context.Background(), []string{"version"}, &out, &errOut); code != 0 || strings.TrimSpace(out.String()) != version {
		t.Fatalf("version: %d %q", code, out.String())
	}
	t.Setenv(tokenEnv, "short-secret")
	code := cli(context.Background(), []string{"check-config", "-config", writeConfig(t, "")}, &out, &errOut)
	if code != 2 || strings.Contains(errOut.String(), "short-secret") {
		t.Fatalf("bad token: %d %q", code, errOut.String())
	}
}
