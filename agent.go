package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"time"
)

// The server's limits per report, with room left for the rest of the body.
const (
	maxItemsPerReport = 500
	maxBytesPerReport = 900_000
)

type agent struct {
	cfg    *config
	client *client
	log    *slog.Logger

	// collect reads the configured sources. With none, a report is a heartbeat.
	collect []func(context.Context) []item

	// From the last response.
	serverInterval time.Duration
	serverTargets  []target

	found discovered // by scanning
}

func newAgent(cfg *config, c *client, log *slog.Logger) *agent {
	a := &agent{cfg: cfg, client: c, log: log}
	a.collect = append(a.collect, a.checkNetwork, a.checkScan, a.checkFiles, a.checkStores)
	return a
}

// interval is the local setting, else the server's, else one hour.
func (a *agent) interval() time.Duration {
	switch {
	case a.cfg.Interval != 0:
		return a.cfg.Interval
	case a.serverInterval != 0:
		return a.serverInterval
	}
	return defaultInterval
}

// run reports until the context ends. A failed report does not stop it.
func (a *agent) run(ctx context.Context) error {
	if a.cfg.Scan.enabled() {
		// Beside the reporting, so that a long scan never delays a report.
		go a.scanEvery(ctx)
	}
	for {
		if err := a.cycle(ctx); err != nil && ctx.Err() == nil {
			a.log.Error("report failed, will try again at the next interval", "error", err)
		}
		// Up to 5% early, so many agents do not report at the same moment.
		d := a.interval()
		d -= rand.N(d / 20)
		if err := a.client.wait(ctx, d); err != nil {
			return err
		}
	}
}

// cycle reports in two parts: a heartbeat, which brings the server's current
// configuration, then whatever the sources hold.
func (a *agent) cycle(ctx context.Context) error {
	before := a.interval()
	if err := a.deliver(ctx, nil); err != nil {
		return err
	}

	var items []item
	for _, collect := range a.collect {
		items = append(items, collect(ctx)...)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(items) == 0 {
		// The server judges "offline" by the interval the agent last reported. If
		// its answer changed it, say so now, or a longer wait looks like an outage.
		if a.interval() != before {
			return a.deliver(ctx, nil)
		}
		return nil
	}
	for _, batch := range batches(items) {
		if err := a.deliver(ctx, batch); err != nil {
			return err
		}
	}
	return nil
}

// deliver sends one batch, halving it if the server finds it too large.
func (a *agent) deliver(ctx context.Context, batch []item) error {
	res, err := a.client.send(ctx, report{
		Agent:        agentInfo{Version: version, Hostname: a.cfg.Hostname, IntervalSeconds: int(a.interval() / time.Second)},
		Certificates: batch,
	})
	var api *apiError
	if errors.As(err, &api) && api.Status == http.StatusRequestEntityTooLarge && len(batch) > 1 {
		half := len(batch) / 2
		if err := a.deliver(ctx, batch[:half]); err != nil {
			return err
		}
		return a.deliver(ctx, batch[half:])
	}
	if err != nil {
		return err
	}

	if d := time.Duration(res.Config.IntervalSeconds) * time.Second; d >= minInterval && d <= maxInterval {
		a.serverInterval = d
	}
	for _, r := range res.Rejected {
		if r.Index >= 0 && r.Index < len(batch) {
			s := batch[r.Index].Source
			a.log.Warn("source rejected", "code", r.Code, "kind", s.Kind, "host", s.Host, "port", s.Port, "location", s.Location)
		}
	}
	for _, w := range res.Warnings {
		a.log.Warn("server warning", "code", w)
	}
	a.log.Info("reported", "sent", len(batch), "accepted", res.Accepted, "monitored", res.Monitored, "allowance", res.Allowance)
	a.serverTargets = res.Config.Targets
	return nil
}

// batches splits items by count and encoded size.
func batches(items []item) [][]item {
	var out [][]item
	start, size := 0, 0
	for i := range items {
		b, _ := json.Marshal(items[i])
		if i > start && (i-start >= maxItemsPerReport || size+len(b)+1 > maxBytesPerReport) {
			out = append(out, items[start:i])
			start, size = i, 0
		}
		size += len(b) + 1
	}
	return append(out, items[start:])
}
