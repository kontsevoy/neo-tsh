package fido2

import (
	"fmt"
	"strings"
)

// DeviceInfo describes a discovered FIDO2/CTAP2 HID security key.
type DeviceInfo struct {
	Path        string // e.g. /dev/hidraw0 on Linux
	ProductName string // friendly name (e.g. "Yubico YubiKey OTP+FIDO+CCID")
}

// PermissionError indicates FIDO2/hidraw devices exist, but the current user
// lacks read/write permissions (typically missing Linux udev rules).
type PermissionError struct {
	DeniedPaths []string
}

func (e *PermissionError) Error() string {
	return fmt.Sprintf("permission denied opening HID device(s) (%s); udev rules for FIDO2 security keys may be required", strings.Join(e.DeniedPaths, ", "))
}

// isFIDOReportDescriptor parses a USB HID report descriptor to check for
// FIDO Alliance Usage Page 0xF1D0 and Usage 0x01 (U2F/CTAP2).
func isFIDOReportDescriptor(desc []byte) bool {
	var usagePage uint32
	var foundPage, foundUsage bool

	for i := 0; i < len(desc); {
		prefix := desc[i]
		i++
		if prefix == 0xFE { // Long item
			if i+1 >= len(desc) {
				break
			}
			dataSize := int(desc[i])
			i += 2 + dataSize
			continue
		}

		sizeCode := prefix & 0x03
		dataSize := int(sizeCode)
		if sizeCode == 3 {
			dataSize = 4
		}
		if i+dataSize > len(desc) {
			break
		}

		var val uint32
		for j := 0; j < dataSize; j++ {
			val |= uint32(desc[i+j]) << (8 * j)
		}
		i += dataSize

		itemType := (prefix >> 2) & 0x03
		itemTag := (prefix >> 4) & 0x0F

		if itemType == 1 && itemTag == 0 { // Global: Usage Page
			usagePage = val
			if usagePage == 0xF1D0 {
				foundPage = true
			}
		} else if itemType == 2 && itemTag == 0 { // Local: Usage
			if usagePage == 0xF1D0 && val == 0x01 {
				foundUsage = true
			}
		}
	}
	return foundPage && foundUsage
}
