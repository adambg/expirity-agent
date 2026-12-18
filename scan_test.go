package main

import (
	"context"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func TestScanFindsAndKeepsFollowing(t *testing.T) {
	ca := issue(t, nil, "Corp CA", true, -time.Hour, 48*time.Hour)
	web := issue(t, &ca, "web.corp.test", false, -time.Hour, 24*time.Hour, "web.corp.test")
	port := serve(t, web, nil)

	a := agentWith(t, "caBundle: "+caFile(t, ca)+"\nscan:\n  ranges: [127.0.0.1]\n  ports: ["+strconv.Itoa(port)+", 1]\n  rate: 100\n")
	if items := a.checkScan(context.Background()); len(items) != 0 {
		t.Fatalf("before a scan: %+v", items)
	}
	a.scan(context.Background())
	items := a.checkScan(context.Background())
	if len(items) != 1 {
		t.Fatalf("items = %+v", items)
	}
	// Found by address, so the name on the certificate is not a mismatch.
	it := items[0]
	if it.Source.Host != "127.0.0.1" || it.Source.Port != port || it.Certificate == nil || !it.Certificate.Trusted {
		t.Errorf("item = %+v %+v", it, it.Certificate)
	}

	// An endpoint that stops answering is reported, not forgotten.
	a.found.add("gone", source{Kind: "network", Host: "127.0.0.1", Port: 1})
	items = a.checkScan(context.Background())
	if len(items) != 2 || !items[1].Failed && !items[0].Failed {
		t.Errorf("items = %+v", items)
	}
}

func TestScanLeavesConfiguredTargetsAlone(t *testing.T) {
	a := agentWith(t, "targets:\n  - {host: 127.0.0.1, port: 8443}\n")
	a.found.add("x", source{Kind: "network", Host: "127.0.0.1", Port: 8443})
	if items := a.checkScan(context.Background()); len(items) != 0 {
		t.Errorf("items = %+v", items)
	}
}

func TestScanConfig(t *testing.T) {
	off := scanConfig{}
	if off.compile() != nil || off.enabled() {
		t.Error("scanning must be off without ranges")
	}
	on := scanConfig{Ranges: []string{"10.0.0.7/24", "192.168.1.5"}}
	if err := on.compile(); err != nil || on.Rate != defaultScanRate || on.Interval != defaultScanInterval || len(on.Ports) == 0 {
		t.Fatalf("= %+v %v", on, err)
	}
	if got := addresses(on.prefixes[0]); len(got) != 254 || got[0] != netip.MustParseAddr("10.0.0.1") {
		t.Errorf("%d addresses from %s", len(got), got[0])
	}
	if got := addresses(on.prefixes[1]); len(got) != 1 {
		t.Errorf("single address = %v", got)
	}
	for _, bad := range []scanConfig{
		{Ranges: []string{"corp.example"}},
		{Ranges: []string{"10.0.0.0/8"}},
		{Ranges: []string{"10.0.0.0/16"}}, // 65536 addresses times the default ports
		{Ranges: []string{"10.0.0.1"}, Ports: []int{70000}},
		{Ranges: []string{"10.0.0.1"}, Rate: 1000},
		{Ranges: []string{"10.0.0.1"}, Interval: time.Minute},
	} {
		if bad.compile() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if startTLSFor(25) != "smtp" || startTLSFor(443) != "" {
		t.Error("startTLSFor")
	}
}

func TestScanStopsWhenAsked(t *testing.T) {
	a := agentWith(t, "scan:\n  ranges: [127.0.0.0/24]\n  ports: [1]\n  rate: 1\n")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	a.scan(ctx)
	if time.Since(start) > 2*time.Second {
		t.Error("did not stop")
	}
}
