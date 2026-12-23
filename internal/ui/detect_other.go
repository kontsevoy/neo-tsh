//go:build !unix

package ui

import (
	"os"
	"time"
)

func queryOSC11Background(_, _ *os.File, _ time.Duration) (Background, bool) {
	return BackgroundDark, false
}
