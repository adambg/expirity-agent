package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	reportPath    = "/api/ingest/v1/report"
	maxAttempts   = 4
	maxRetryAfter = 5 * time.Minute
)

// apiError is an answer other than 200.
type apiError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *apiError) Error() string {
	return fmt.Sprintf("server answered %d %s: %s", e.Status, e.Code, e.Message)
}

type client struct {
	cfg  *config
	http *http.Client
	wait func(context.Context, time.Duration) error // replaced in tests
}

func newClient(cfg *config) *client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.Server.Proxy != "" {
		proxy, _ := url.Parse(cfg.Server.Proxy) // validated by loadConfig
		transport.Proxy = http.ProxyURL(proxy)
	}
	return &client{
		cfg: cfg,
		http: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			// A redirect is an error: the token goes to the configured server only.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		wait: sleep,
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// send posts one report, retrying network errors, 429 and 5xx.
func (c *client) send(ctx context.Context, r report) (*response, error) {
	if r.Certificates == nil {
		r.Certificates = []item{}
	}
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	token, err := c.cfg.token()
	if err != nil {
		return nil, err
	}

	backoff := 2 * time.Second
	for attempt := 1; ; attempt++ {
		resp, err := c.post(ctx, token, body)
		if err == nil {
			return resp, nil
		}
		delay := backoff
		var api *apiError
		if errors.As(err, &api) {
			if api.Status != http.StatusTooManyRequests && api.Status < 500 {
				return nil, err
			}
			if api.RetryAfter > 0 {
				delay = min(api.RetryAfter, maxRetryAfter)
			}
		}
		if attempt == maxAttempts || ctx.Err() != nil {
			return nil, err
		}
		if werr := c.wait(ctx, delay); werr != nil {
			return nil, werr
		}
		backoff *= 4
	}
}

func (c *client) post(ctx context.Context, token string, body []byte) (*response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Server.URL+reportPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "expirity-agent/"+version)

	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}

	if res.StatusCode != http.StatusOK {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(data, &e) // a proxy's error page has no code
		api := &apiError{Status: res.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
		if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s > 0 {
			api.RetryAfter = time.Duration(s) * time.Second
		}
		return nil, api
	}
	out := &response{}
	if err := json.Unmarshal(data, out); err != nil || !out.OK {
		return nil, errors.New("the answer is not an Expirity response; check server.url and any proxy")
	}
	return out, nil
}
