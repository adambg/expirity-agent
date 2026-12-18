package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLogFileKeepsOneOldCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "a.log")
	l, err := openLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.max = 10
	for _, line := range []string{"first\n", "second\n", "third\n"} {
		if _, err := l.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	for file, want := range map[string]string{path: "third\n", path + ".1": "second\n"} {
		if got, err := os.ReadFile(file); err != nil || string(got) != want {
			t.Errorf("%s = %q %v", file, got, err)
		}
	}
}
