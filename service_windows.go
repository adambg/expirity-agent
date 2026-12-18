package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName = "expirity-agent"
	// A virtual account: its own identity, no password, few rights.
	serviceAccount = `NT SERVICE\` + serviceName
)

// runAsService takes over when Windows started the process as a service.
func runAsService(args []string) (handled bool, code int) {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false, 0
	}
	if err := svc.Run(serviceName, &service{args: args}); err != nil {
		return true, 1
	}
	return true, 0
}

type service struct{ args []string }

// Execute runs the command line until Windows asks the service to stop.
func (s *service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	// A service has no console, so everything goes to a file beside the
	// configuration, including configuration errors.
	var out io.Writer = io.Discard
	if path := configArg(s.args); path != "" {
		if f, err := openLogFile(filepath.Join(filepath.Dir(path), "logs", "expirity-agent.log")); err == nil {
			defer f.Close()
			out = f
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- cli(ctx, s.args, out, out) }()

	const accepts = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	for {
		select {
		case code := <-done:
			// It ended by itself: report it as a failure.
			return true, uint32(code)
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func configArg(args []string) string {
	for i, a := range args {
		if a == "-config" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// serviceCommand is "service install" or "service uninstall".
func serviceCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "install" && args[0] != "uninstall") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	flags := flag.NewFlagSet("service", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "expirity-agent.yaml", "configuration file")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	if args[0] == "install" {
		err = installService(*path, stdout)
	} else {
		err = uninstallService(stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, "service:", err)
		return 1
	}
	return 0
}

func connect() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("%w (run this from an administrator prompt)", err)
	}
	return m, nil
}

func installService(configPath string, stdout io.Writer) error {
	path, err := filepath.Abs(configPath)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	// The service does not see the installer's environment.
	if cfg.Server.TokenFile == "" {
		return errors.New("set server.tokenFile: a service cannot use the token of your environment")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:      "Expirity Agent",
		Description:      "Reports certificates inside this network to Expirity.",
		StartType:        mgr.StartAutomatic,
		ServiceStartName: serviceAccount,
	}, "run", "-config", path)
	if err != nil {
		return err
	}
	defer s.Close()
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: time.Minute}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 86400); err != nil {
		fmt.Fprintln(stdout, "warning: could not set restart on failure:", err)
	}

	// The one permission the service needs that it does not already have. It is
	// added to the log folder only; nothing is removed.
	logs := filepath.Join(filepath.Dir(path), "logs")
	if err := os.MkdirAll(logs, 0o750); err != nil {
		return err
	}
	if out, err := exec.Command("icacls", logs, "/grant", serviceAccount+":(OI)(CI)M").CombinedOutput(); err != nil {
		fmt.Fprintf(stdout, "warning: could not let the service write to %s: %s\n", logs, out)
	}

	fmt.Fprintf(stdout, `Installed, running as %s. Not started yet.

1. Keep the token private (this leaves it readable by administrators and the service):
   icacls "%s" /inheritance:r /grant:r "*S-1-5-32-544:F" "*S-1-5-18:F" "%s:R"
2. Start it:
   sc.exe start %s
Logs: %s
`, serviceAccount, cfg.Server.TokenFile, serviceAccount, serviceName, logs)
	return nil
}

func uninstallService(stdout io.Writer) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop) // fails when it is not running, which is fine
	if err := s.Delete(); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Removed. The configuration, token and logs are left in place.")
	return nil
}
