//go:build !windows

package main

import (
	"fmt"
	"io"
)

func runAsService([]string) (bool, int) { return false, 0 }

func serviceCommand(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "service: this command is for Windows; on Linux use expirity-agent.service")
	return 2
}
