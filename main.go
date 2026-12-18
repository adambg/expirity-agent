// Command expirity-agent reports certificates from inside a private network to Expirity.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// version is overridden by release builds: -ldflags "-X main.version=X.Y.Z".
var version = "0.2.0-dev"

const usage = `Usage: expirity-agent <command> [-config file]

Commands:
  run           report now and then at every interval
  once          report one time and exit
  check-config  validate the configuration and token, send nothing
  service       install or uninstall the Windows service
  version       print the version
`

func main() {
	if handled, code := runAsService(os.Args[1:]); handled {
		os.Exit(code)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(cli(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// cli runs one command and returns the exit code: 0 ok, 1 failed, 2 usage or configuration.
func cli(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	command := args[0]
	switch command {
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "service":
		return serviceCommand(args[1:], stdout, stderr)
	case "run", "once", "check-config":
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}

	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "expirity-agent.yaml", "configuration file")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}

	cfg, err := loadConfig(*path)
	if err == nil {
		_, err = cfg.token()
	}
	if err != nil {
		fmt.Fprintln(stderr, "configuration:", err)
		return 2
	}
	if command == "check-config" {
		fmt.Fprintln(stdout, "configuration ok")
		return 0
	}

	out := stderr
	if cfg.Log.File != "" {
		f, err := openLogFile(cfg.Log.File)
		if err != nil {
			fmt.Fprintln(stderr, "configuration: log.file:", err)
			return 2
		}
		defer f.Close()
		out = f
	}
	log := newLogger(out, cfg.Log)
	agent := newAgent(cfg, newClient(cfg), log)
	log.Info("expirity-agent started", "version", version, "server", cfg.Server.URL)

	if command == "once" {
		agent.scan(ctx)
		if err := agent.cycle(ctx); err != nil {
			log.Error("report failed", "error", err)
			return 1
		}
		return 0
	}
	if err := agent.run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("stopped", "error", err)
		return 1
	}
	log.Info("expirity-agent stopped")
	return 0
}

func newLogger(w io.Writer, c logConfig) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(c.Level)) // validated by loadConfig
	opts := &slog.HandlerOptions{Level: level}
	if c.Format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}
