package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	tokenEnv        = "EXPIRITY_AGENT_TOKEN"
	defaultURL      = "https://console.expirity.io"
	defaultInterval = time.Hour
	minInterval     = time.Minute
	maxInterval     = 24 * time.Hour
)

type config struct {
	Server serverConfig `yaml:"server"`
	// Interval between reports. When unset the server's value is used.
	Interval time.Duration `yaml:"interval"`
	// Hostname reported for this agent. Defaults to the machine's name.
	Hostname string    `yaml:"hostname"`
	Log      logConfig `yaml:"log"`
}

type serverConfig struct {
	URL       string `yaml:"url"`
	TokenFile string `yaml:"tokenFile"`
	Proxy     string `yaml:"proxy"` // empty = HTTPS_PROXY / NO_PROXY
}

type logConfig struct {
	Level  string `yaml:"level"`  // debug, info, warn, error
	Format string `yaml:"format"` // text, json
}

// loadConfig reads and validates the file. Unknown keys are errors, so a typo
// does not silently change what the agent does.
func loadConfig(path string) (*config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &config{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	if c.Server.URL == "" {
		c.Server.URL = defaultURL
	}
	c.Server.URL = strings.TrimRight(c.Server.URL, "/")
	if err := checkServerURL(c.Server.URL); err != nil {
		return nil, err
	}
	if c.Server.Proxy != "" {
		if u, err := url.Parse(c.Server.Proxy); err != nil || u.Host == "" {
			return nil, errors.New("server.proxy is not a URL such as http://proxy.example:3128")
		}
	}
	if c.Server.TokenFile != "" && !filepath.IsAbs(c.Server.TokenFile) {
		c.Server.TokenFile = filepath.Join(filepath.Dir(path), c.Server.TokenFile)
	}
	if c.Interval != 0 && (c.Interval < minInterval || c.Interval > maxInterval) {
		return nil, fmt.Errorf("interval must be between %s and %s", minInterval, maxInterval)
	}
	if c.Hostname == "" {
		c.Hostname, _ = os.Hostname()
	}
	if len(c.Hostname) > 253 {
		return nil, errors.New("hostname is too long")
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(c.Log.Level)); err != nil {
		return nil, errors.New("log.level must be debug, info, warn or error")
	}
	if c.Log.Format == "" {
		c.Log.Format = "text"
	}
	if c.Log.Format != "text" && c.Log.Format != "json" {
		return nil, errors.New("log.format must be text or json")
	}
	return c, nil
}

// checkServerURL requires HTTPS, so the token never crosses a network in the
// clear. Plain HTTP is allowed to this machine only, for testing.
func checkServerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("server.url is not a valid URL")
	}
	switch host := u.Hostname(); {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1"):
		return nil
	}
	return errors.New("server.url must use https")
}

// token returns the agent token from the environment or the token file. It is
// read every time, so a replaced file takes effect without a restart.
func (c *config) token() (string, error) {
	t := os.Getenv(tokenEnv)
	if t == "" {
		if c.Server.TokenFile == "" {
			return "", fmt.Errorf("no token: set %s or server.tokenFile", tokenEnv)
		}
		data, err := os.ReadFile(c.Server.TokenFile)
		if err != nil {
			return "", fmt.Errorf("server.tokenFile: %w", err)
		}
		t = string(data)
	}
	t = strings.TrimSpace(t)
	// The token is never part of an error message.
	if len(t) < 20 || len(t) > 200 || strings.ContainsAny(t, " \t\r\n") {
		return "", errors.New("the token does not look like an agent token")
	}
	return t, nil
}
