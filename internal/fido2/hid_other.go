//go:build !linux

package fido2

import (
	"fmt"
	"io"
	"runtime"
)

// Enumerate returns no direct USB HID devices on non-Linux builds (CGO_ENABLED=0).
// On macOS, --mfa-mode=auto automatically falls back to Browser MFA (which natively
// supports Touch ID, Apple Passkeys, and USB security keys via the browser).
func Enumerate() ([]DeviceInfo, error) {
	return nil, nil
}

func openHIDDevice(_ DeviceInfo) (io.ReadWriteCloser, error) {
	return nil, fmt.Errorf("direct USB HID CTAP2 is not supported on %s with CGO_ENABLED=0; use --mfa-mode=browser", runtime.GOOS)
}
