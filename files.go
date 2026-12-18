package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxFileSize = 1 << 20

var errNoCertificate = errors.New("no certificate in the file")

// checkFiles reports one certificate for each file named in the configuration.
func (a *agent) checkFiles(ctx context.Context) []item {
	var items []item
	seen := map[string]bool{}
	for _, pattern := range a.cfg.Files {
		glob := strings.ContainsAny(pattern, "*?[")
		paths := []string{pattern}
		if glob {
			paths, _ = filepath.Glob(pattern) // the pattern was checked by loadConfig
			if len(paths) == 0 {
				a.log.Warn("no file matches", "pattern", pattern)
			}
		}
		for _, path := range paths {
			if ctx.Err() != nil {
				return nil
			}
			if seen[path] {
				continue
			}

			chain, err := readCertificates(path)
			// A pattern may well match keys or directories; a file named
			// outright is expected to hold a certificate.
			if glob && (errors.Is(err, errNoCertificate) || errors.Is(err, errNotAFile)) {
				a.log.Debug("skipped", "file", path, "reason", err)
				continue
			}
			seen[path] = true
			if len(items) == maxTargets {
				a.log.Warn("too many certificate files, the rest are skipped", "limit", maxTargets)
				return items
			}
			s := source{Kind: "file", Location: path}
			if err != nil {
				items = append(items, item{Source: s, Failed: true, FailureReason: fileFailure(err)})
				continue
			}
			items = append(items, item{Source: s, Certificate: describe(chain, "", a.cfg.roots, time.Now())})
		}
	}
	return items
}

var errNotAFile = errors.New("not a regular file")

// readCertificates returns the file's certificates with the one to report first:
// the first that is not a CA, else the first. The others help verify it.
func readCertificates(path string) ([]*x509.Certificate, error) {
	// Checked before opening: opening a named pipe would block.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotAFile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, errNoCertificate
	}

	chain := parseCertificates(data)
	if len(chain) == 0 {
		return nil, errNoCertificate
	}
	for i, c := range chain {
		if !c.IsCA {
			chain[0], chain[i] = chain[i], chain[0]
			break
		}
	}
	return chain, nil
}

// parseCertificates reads PEM or DER. In a PEM file only the certificate blocks
// are decoded: a private key in the same file is never parsed.
func parseCertificates(data []byte) []*x509.Certificate {
	begin, end := []byte("-----BEGIN CERTIFICATE-----"), []byte("-----END CERTIFICATE-----")
	if !bytes.Contains(data, []byte("-----BEGIN ")) {
		certs, err := x509.ParseCertificates(data)
		if err != nil {
			return nil
		}
		return certs
	}
	var out []*x509.Certificate
	for {
		i := bytes.Index(data, begin)
		if i < 0 {
			return out
		}
		data = data[i:]
		j := bytes.Index(data, end)
		if j < 0 {
			return out
		}
		if block, _ := pem.Decode(data[:j+len(end)]); block != nil {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				out = append(out, c)
			}
		}
		data = data[j+len(end):]
	}
}

func fileFailure(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "file not found"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, errNoCertificate), errors.Is(err, errNotAFile):
		return err.Error()
	}
	return "could not read the file"
}

// checkFilePatterns resolves relative paths against the configuration's folder.
func checkFilePatterns(patterns []string, dir string) error {
	for i, p := range patterns {
		if p == "" {
			return errors.New("files: empty path")
		}
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, p)
		}
		p = filepath.Clean(p)
		if _, err := filepath.Match(p, ""); err != nil {
			return errors.New("files: bad pattern " + patterns[i])
		}
		patterns[i] = p
	}
	return nil
}
