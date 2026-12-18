package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	probeTimeout = 10 * time.Second
	probeWorkers = 16
)

// Trust reasons of the protocol.
const (
	reasonSelfSigned       = "self_signed"
	reasonUntrustedChain   = "untrusted_chain"
	reasonHostnameMismatch = "hostname_mismatch"
	reasonNotYetValid      = "not_yet_valid"
)

// checkNetwork reads the certificate of every network target.
func (a *agent) checkNetwork(ctx context.Context) []item {
	sources, denied, unknown := a.mergeTargets()
	if denied > 0 {
		a.log.Warn("targets from Expirity are outside serverTargets in the local configuration and were skipped", "targets", denied)
	}
	if unknown > 0 {
		a.log.Warn("targets with a protocol this version does not know were skipped; upgrade the agent", "targets", unknown)
	}
	return a.probeAll(ctx, sources, func(s source) string {
		if s.SNI != "" {
			return s.SNI
		}
		return s.Host
	})
}

// probeAll reads the sources, a few at a time. name gives the host name each
// certificate has to match, empty for none.
func (a *agent) probeAll(ctx context.Context, sources []source, name func(source) string) []item {
	items := make([]item, len(sources))
	var wg sync.WaitGroup
	slots := make(chan struct{}, probeWorkers)
	for i, s := range sources {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			items[i] = a.probe(ctx, s, name(s), probeTimeout)
		}()
	}
	wg.Wait()
	// Shutting down: results of cut-off connections are not real failures.
	if ctx.Err() != nil {
		return nil
	}
	return items
}

// probe makes one TLS handshake and describes the certificate presented.
func (a *agent) probe(ctx context.Context, s source, name string, timeout time.Duration) item {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	sni := s.SNI
	if sni == "" {
		sni = s.Host
	}
	conn, err := dialTLS(ctx, s, &tls.Config{
		ServerName: sni, // not sent when it is an IP address
		// Verification happens in verdict, so that an untrusted certificate is
		// read and reported instead of ending the handshake.
		InsecureSkipVerify: true,
		// Old internal servers are exactly the ones worth watching.
		MinVersion: tls.VersionTLS10,
	})
	if err != nil {
		a.log.Debug("target failed", "host", s.Host, "port", s.Port, "error", err)
		return item{Source: s, Failed: true, FailureReason: failureReason(err)}
	}
	defer conn.Close()
	chain := conn.ConnectionState().PeerCertificates
	if len(chain) == 0 {
		return item{Source: s, Failed: true, FailureReason: "no certificate presented"}
	}
	return item{Source: s, Certificate: describe(chain, name, a.cfg.roots, time.Now())}
}

// dialTLS connects, asks for TLS first where the protocol needs it, and
// completes the handshake.
func dialTLS(ctx context.Context, s source, cfg *tls.Config) (*tls.Conn, error) {
	var dialer net.Dialer
	plain, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(s.Host, strconv.Itoa(s.Port)))
	if err != nil {
		return nil, err
	}
	conn := tls.Client(plain, cfg)
	if deadline, ok := ctx.Deadline(); ok {
		_ = plain.SetDeadline(deadline)
	}
	if s.StartTLS != "" {
		err = startTLS(plain, s.StartTLS)
	}
	if err == nil {
		err = conn.HandshakeContext(ctx)
	}
	if err != nil {
		plain.Close()
		return nil, err
	}
	return conn, nil
}

// failureReason is short and stable: no addresses or port numbers of this host.
func failureReason(err error) string {
	var dns *net.DNSError
	var timeout net.Error
	switch {
	case errors.As(err, &dns) && dns.IsNotFound:
		return "name not found"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timed out"
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "actively refused"):
		return "connection refused"
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		err = op.Err
	}
	return clip(err.Error(), 200)
}

// describe turns a presented chain into the public facts that are reported.
func describe(chain []*x509.Certificate, name string, roots *x509.CertPool, now time.Time) *leaf {
	c := chain[0]
	sum := sha256.Sum256(c.Raw)
	out := &leaf{
		Fingerprint: hex.EncodeToString(sum[:]),
		NotBefore:   c.NotBefore.UTC(),
		NotAfter:    c.NotAfter.UTC(),
		Issuer:      clip(c.Issuer.CommonName, 512),
		SANs:        []string{},
	}
	if out.Issuer == "" {
		out.Issuer = clip(c.Issuer.String(), 512)
	}
	if len(c.Issuer.Organization) > 0 {
		out.IssuerOrg = clip(c.Issuer.Organization[0], 256)
	}
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	for _, n := range names {
		if len(out.SANs) < 100 && len(n) <= 253 {
			out.SANs = append(out.SANs, n)
		}
	}
	switch key := c.PublicKey.(type) {
	case *rsa.PublicKey:
		out.KeyAlgo, out.KeyBits = "RSA", key.Size()*8
	case *ecdsa.PublicKey:
		out.KeyAlgo, out.KeyBits = "ECDSA", key.Curve.Params().BitSize
	case ed25519.PublicKey:
		out.KeyAlgo, out.KeyBits = "Ed25519", 256
	}
	out.TrustReason = verdict(chain, name, roots, now)
	out.Trusted = out.TrustReason == ""
	return out
}

// verdict is empty for a trusted certificate. Expiry is not part of it: the
// server reads that from the dates, so an expired certificate is judged as of
// its last valid moment.
func verdict(chain []*x509.Certificate, name string, roots *x509.CertPool, now time.Time) string {
	c := chain[0]
	if now.Before(c.NotBefore) {
		return reasonNotYetValid
	}
	// A certificate from a file or a store has no name to match, and may be
	// meant for something other than a server.
	var usage []x509.ExtKeyUsage
	if name == "" {
		usage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	} else if c.VerifyHostname(name) != nil {
		return reasonHostnameMismatch
	}
	if now.After(c.NotAfter) {
		now = c.NotAfter
	}
	intermediates := x509.NewCertPool()
	for _, i := range chain[1:] {
		intermediates.AddCert(i)
	}
	_, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: usage})
	switch {
	case err == nil:
		return ""
	case bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil:
		return reasonSelfSigned
	}
	return reasonUntrustedChain
}

// clip cuts a string to max bytes without splitting a character.
func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}
