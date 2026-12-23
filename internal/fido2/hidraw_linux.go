//go:build linux

package fido2

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

// Linux hidraw ioctl constants (<linux/hidraw.h>).
const (
	hidMaxDescriptorSize = 4096
	hidiocGRDescSize     = 0x80044801 // _IOR('H', 0x01, int)
	hidiocGRDesc         = 0x90044802 // _IOR('H', 0x02, struct hidraw_report_descriptor)
)

type hidrawReportDescriptor struct {
	Size  uint32
	Value [hidMaxDescriptorSize]byte
}

// DeviceInfo describes a discovered FIDO2/CTAP2 HID security key.
type DeviceInfo struct {
	Path        string // e.g. /dev/hidraw0
	ProductName string // friendly name from sysfs uevent (e.g. "Yubico YubiKey OTP+FIDO+CCID")
}

// PermissionError indicates FIDO2/hidraw devices exist on Linux, but the current user
// lacks read/write permissions (typically missing udev rules).
type PermissionError struct {
	DeniedPaths []string
}

func (e *PermissionError) Error() string {
	return fmt.Sprintf("permission denied opening HID device(s) (%s); udev rules for FIDO2 security keys may be required", strings.Join(e.DeniedPaths, ", "))
}

// Enumerate discovers all accessible Linux FIDO2/CTAP2 HID devices under /dev/hidraw*.
// If no accessible FIDO devices were found and one or more /dev/hidraw* nodes returned
// EACCES/EPERM, returns a *PermissionError so the CLI can display a helpful udev hint.
func Enumerate() ([]DeviceInfo, error) {
	matches, err := filepath.Glob("/dev/hidraw*")
	if err != nil || len(matches) == 0 {
		return nil, nil
	}
	sort.Strings(matches)

	var devices []DeviceInfo
	var denied []string

	for _, path := range matches {
		name := readSysfsProductName(filepath.Base(path))

		// First check sysfs report descriptor (readable even if /dev/hidrawN has restricted perms)
		// so we know whether a permission-denied device is actually a FIDO key!
		sysDesc := readSysfsReportDescriptor(filepath.Base(path))
		if len(sysDesc) > 0 && !isFIDOReportDescriptor(sysDesc) {
			continue
		}

		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
				if len(sysDesc) > 0 || looksLikeSecurityKeyName(name) {
					denied = append(denied, path)
				}
			}
			continue
		}

		isFIDO := len(sysDesc) > 0 && isFIDOReportDescriptor(sysDesc)
		if !isFIDO {
			desc, descErr := readIoctlReportDescriptor(f.Fd())
			if descErr == nil && isFIDOReportDescriptor(desc) {
				isFIDO = true
			}
		}
		f.Close()

		if isFIDO {
			if name == "" {
				name = "FIDO2 Security Key (" + filepath.Base(path) + ")"
			}
			devices = append(devices, DeviceInfo{
				Path:        path,
				ProductName: name,
			})
		}
	}

	if len(devices) == 0 && len(denied) > 0 {
		return nil, &PermissionError{DeniedPaths: denied}
	}
	return devices, nil
}

func readIoctlReportDescriptor(fd uintptr) ([]byte, error) {
	var size uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, hidiocGRDescSize, uintptr(unsafe.Pointer(&size))); errno != 0 {
		return nil, errno
	}
	if size == 0 || size > hidMaxDescriptorSize {
		return nil, fmt.Errorf("invalid report descriptor size %d", size)
	}
	var desc hidrawReportDescriptor
	desc.Size = size
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, hidiocGRDesc, uintptr(unsafe.Pointer(&desc))); errno != 0 {
		return nil, errno
	}
	out := make([]byte, desc.Size)
	copy(out, desc.Value[:desc.Size])
	return out, nil
}

func readSysfsReportDescriptor(hidName string) []byte {
	b, err := os.ReadFile(filepath.Join("/sys/class/hidraw", hidName, "device", "report_descriptor"))
	if err != nil {
		return nil
	}
	return b
}

func readSysfsProductName(hidName string) string {
	b, err := os.ReadFile(filepath.Join("/sys/class/hidraw", hidName, "device", "uevent"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "HID_NAME=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "HID_NAME="))
		}
	}
	return ""
}

func looksLikeSecurityKeyName(name string) bool {
	l := strings.ToLower(name)
	for _, kw := range []string{"fido", "u2f", "yubikey", "yubico", "solokey", "titan", "nitrokey", "feitian", "onlykey", "security key"} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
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
