//go:build darwin

package host

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	ramOnce     sync.Once
	cachedRAMGB int

	chipOnce   sync.Once
	cachedChip string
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

// HostTotalRAMGB returns total physical RAM in whole GiB on macOS via sysctl (cached once per process).
func HostTotalRAMGB() int {
	ramOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "/usr/sbin/sysctl", "-n", "hw.memsize").Output()
		if err != nil {
			return
		}
		bytesVal, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
		if err != nil {
			return
		}
		cachedRAMGB = int((bytesVal + (1024*1024*1024 - 1)) / (1024 * 1024 * 1024))
	})
	return cachedRAMGB
}

// HostChipName returns the Apple Silicon / CPU brand string via sysctl (cached once per process).
func HostChipName() string {
	chipOnce.Do(func() {
		cachedChip = "Apple Silicon"
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
			if brand := strings.TrimSpace(string(out)); brand != "" {
				cachedChip = brand
			}
		}
	})
	return cachedChip
}
