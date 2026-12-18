package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	defaultScanRate     = 20 // new connections per second
	maxScanRate         = 200
	defaultScanInterval = 24 * time.Hour
	minScanInterval     = time.Hour
	maxScanHostBits     = 16 // a /16 of IPv4
	maxScanProbes       = 100_000
	scanTimeout         = 3 * time.Second
	scanWorkers         = 64
)

var defaultScanPorts = []int{443, 465, 636, 993, 995, 8443}

// scanConfig is off unless ranges are listed. It is local only: the server can
// neither start a scan nor widen one.
type scanConfig struct {
	Ranges   []string      `yaml:"ranges"` // addresses or CIDR ranges
	Ports    []int         `yaml:"ports"`
	Rate     int           `yaml:"rate"`
	Interval time.Duration `yaml:"interval"`

	prefixes []netip.Prefix
}

func (s *scanConfig) enabled() bool { return len(s.prefixes) > 0 }

func (s *scanConfig) compile() error {
	if len(s.Ranges) == 0 {
		return nil
	}
	if len(s.Ports) == 0 {
		s.Ports = defaultScanPorts
	}
	for _, port := range s.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("scan.ports: %d is not a port", port)
		}
	}
	if s.Rate == 0 {
		s.Rate = defaultScanRate
	}
	if s.Rate < 1 || s.Rate > maxScanRate {
		return fmt.Errorf("scan.rate must be between 1 and %d", maxScanRate)
	}
	if s.Interval == 0 {
		s.Interval = defaultScanInterval
	}
	if s.Interval < minScanInterval {
		return fmt.Errorf("scan.interval must be at least %s", minScanInterval)
	}

	probes := 0
	for _, r := range s.Ranges {
		prefix, err := netip.ParsePrefix(r)
		if err != nil {
			addr, addrErr := netip.ParseAddr(r)
			if addrErr != nil || addr.Zone() != "" {
				return fmt.Errorf("scan.ranges: %q is not an address or a CIDR range", r)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		bits := prefix.Addr().BitLen() - prefix.Bits()
		if bits > maxScanHostBits {
			return fmt.Errorf("scan.ranges: %q is too large, the largest is %d addresses", r, 1<<maxScanHostBits)
		}
		probes += (1 << bits) * len(s.Ports)
		if probes > maxScanProbes {
			return errors.New("scan: too many addresses and ports, use smaller ranges or fewer ports")
		}
		s.prefixes = append(s.prefixes, prefix.Masked())
	}
	return nil
}

// addresses of a range, without the network and broadcast address of IPv4.
func addresses(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
		out = append(out, a)
	}
	if p.Addr().Is4() && p.Bits() <= 30 {
		out = out[1 : len(out)-1]
	}
	return out
}

// startTLSFor is the protocol to ask for TLS with on a well-known plain port.
func startTLSFor(port int) string {
	for protocol, p := range startTLSPorts {
		if p == port {
			return protocol
		}
	}
	return ""
}

// discovered holds the endpoints scans have found. They stay until the agent
// restarts, so that one which stops answering is reported as failing.
type discovered struct {
	mu      sync.Mutex
	sources map[string]source
}

func (d *discovered) add(key string, s source) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sources == nil {
		d.sources = map[string]source{}
	}
	if _, ok := d.sources[key]; !ok && len(d.sources) >= maxTargets {
		return false
	}
	d.sources[key] = s
	return true
}

func (d *discovered) list() []source {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]source, 0, len(d.sources))
	keys := make([]string, 0, len(d.sources))
	for key := range d.sources {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		out = append(out, d.sources[key])
	}
	return out
}

// scan tries every address and port of the ranges once, at the configured rate,
// and remembers those that present a certificate.
func (a *agent) scan(ctx context.Context) {
	cfg := &a.cfg.Scan
	if !cfg.enabled() {
		return
	}
	start := time.Now()
	ticker := time.NewTicker(time.Second / time.Duration(cfg.Rate))
	defer ticker.Stop()
	slots := make(chan struct{}, scanWorkers)
	var wg sync.WaitGroup
	defer wg.Wait()

	probes := 0
	for _, prefix := range cfg.prefixes {
		for _, addr := range addresses(prefix) {
			for _, port := range cfg.Ports {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				slots <- struct{}{}
				wg.Add(1)
				probes++
				s := source{Kind: "network", Host: addr.String(), Port: port, StartTLS: startTLSFor(port)}
				go func() {
					defer func() { <-slots; wg.Done() }()
					// Most addresses have nothing listening: not a failure.
					if a.probe(ctx, s, "", scanTimeout).Certificate == nil {
						return
					}
					if !a.found.add(targetKey(s.Host, s.Port, ""), s) {
						a.log.Warn("too many endpoints found, the rest are skipped", "limit", maxTargets)
					}
				}()
			}
		}
	}
	wg.Wait()
	a.log.Info("scan finished", "tried", probes, "found", len(a.found.list()), "took", time.Since(start).Round(time.Second))
}

// scanEvery repeats the scan until the context ends.
func (a *agent) scanEvery(ctx context.Context) {
	for ctx.Err() == nil {
		a.scan(ctx)
		if a.client.wait(ctx, a.cfg.Scan.Interval) != nil {
			return
		}
	}
}

// checkScan reads the certificates of the endpoints found so far. One that is
// also a configured target is left to checkNetwork.
func (a *agent) checkScan(ctx context.Context) []item {
	listed := map[string]bool{}
	targets, _, _ := a.mergeTargets()
	for _, s := range targets {
		listed[targetKey(s.Host, s.Port, s.SNI)] = true
	}
	var sources []source
	for _, s := range a.found.list() {
		if !listed[targetKey(s.Host, s.Port, "")] {
			sources = append(sources, s)
		}
	}
	// A found address has no name to verify.
	return a.probeAll(ctx, sources, func(source) string { return "" })
}
