//go:build darwin

package host

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// DiskSpaceGB returns available and total GiB on the filesystem containing targetPath.
func DiskSpaceGB(targetPath string) (freeGB, totalGB float64) {
	p := strings.TrimSpace(targetPath)
	if p == "" {
		p = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		if err := syscall.Statfs("/", &st); err != nil {
			return 0, 0
		}
	}
	bsize := uint64(st.Bsize)
	total := float64(st.Blocks*bsize) / (1024 * 1024 * 1024)
	free := float64(st.Bavail*bsize) / (1024 * 1024 * 1024)
	return free, total
}

// HostTotalRAMGB returns total physical RAM in whole GiB on macOS via sysctl.
func HostTotalRAMGB() int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/sysctl", "-n", "hw.memsize").Output()
	if err != nil {
		return 0
	}
	bytesVal, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0
	}
	return int((bytesVal + (1024*1024*1024 - 1)) / (1024 * 1024 * 1024))
}

// HostChipName returns the Apple Silicon / CPU brand string via sysctl.
func HostChipName() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
		if brand := strings.TrimSpace(string(out)); brand != "" {
			return brand
		}
	}
	return "Apple Silicon"
}
