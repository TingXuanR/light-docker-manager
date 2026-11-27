//go:build !darwin

package host

import "runtime"

// DiskSpaceGB returns (0, 0) on non-macOS test hosts.
func DiskSpaceGB(targetPath string) (freeGB, totalGB float64) {
	return 0, 0
}

// HostTotalRAMGB returns 0 on non-macOS test hosts.
func HostTotalRAMGB() int {
	return 0
}

// HostChipName returns runtime.GOARCH on non-macOS hosts.
func HostChipName() string {
	return runtime.GOARCH
}
