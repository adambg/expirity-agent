//go:build !windows

package main

import "errors"

const storesSupported = false

func readStore(string, string) ([][]byte, error) {
	return nil, errors.New("certificate stores are available on Windows only")
}
