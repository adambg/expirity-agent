package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/svc"
)

// Drives the service handler without installing anything.
func TestServiceLogsAConfigurationError(t *testing.T) {
	dir := t.TempDir()
	s := &service{args: []string{"run", "-config", filepath.Join(dir, "missing.yaml")}}
	status := make(chan svc.Status, 8)
	failed, code := s.Execute(nil, make(chan svc.ChangeRequest), status)
	if !failed || code != 2 {
		t.Errorf("= %v %d", failed, code)
	}
	data, err := os.ReadFile(filepath.Join(dir, "logs", "expirity-agent.log"))
	if err != nil || !strings.Contains(string(data), "configuration:") {
		t.Errorf("log = %q %v", data, err)
	}
}
