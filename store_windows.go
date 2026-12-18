package main

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const storesSupported = true

// From wincrypt.h.
const (
	certStoreProvSystemW  = 10
	certStoreCurrentUser  = 1 << 16
	certStoreLocalMachine = 2 << 16
	certStoreReadOnly     = 0x8000
	certStoreOpenExisting = 0x4000
	cryptNotFound         = syscall.Errno(0x80092004)
)

// readStore returns the DER of every certificate in a store. It opens the store
// read-only and reads the public certificates; private keys are not touched.
func readStore(location, name string) ([][]byte, error) {
	flags := uint32(certStoreReadOnly | certStoreOpenExisting)
	if location == "CurrentUser" {
		flags |= certStoreCurrentUser
	} else {
		flags |= certStoreLocalMachine
	}
	wide, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	store, err := syscall.CertOpenStore(certStoreProvSystemW, 0, 0, flags, uintptr(unsafe.Pointer(wide)))
	runtime.KeepAlive(wide)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	defer syscall.CertCloseStore(store, 0)

	var out [][]byte
	var cert *syscall.CertContext
	for {
		// Each call frees the previous context.
		cert, err = syscall.CertEnumCertificatesInStore(store, cert)
		if cert == nil {
			if err == nil || errors.Is(err, cryptNotFound) {
				return out, nil
			}
			return nil, fmt.Errorf("list: %w", err)
		}
		der := unsafe.Slice(cert.EncodedCert, cert.Length)
		out = append(out, append([]byte(nil), der...))
	}
}
