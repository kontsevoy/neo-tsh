//go:build !linux

package cli

import (
	"fmt"
	"runtime"
)

func lockProcessMemory() error {
	return fmt.Errorf("mlockall is not supported on %s", runtime.GOOS)
}
