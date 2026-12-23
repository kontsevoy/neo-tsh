//go:build linux

package cli

import "syscall"

func lockProcessMemory() error {
	return syscall.Mlockall(syscall.MCL_CURRENT | syscall.MCL_FUTURE)
}
