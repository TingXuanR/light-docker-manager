package wsl

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"light-docker-manager/internal/config"
)

func TestParseWSLListVerboseFiltersDockerDesktop(t *testing.T) {
	sample := "  NAME              STATE           VERSION\r\n* Ubuntu-24.04      Running         2\r\n  docker-desktop    Stopped         2\r\n  Debian            Stopped         2\r\n"
	list := ParseWSLListVerbose(sample)
	if len(list) != 2 {
		t.Fatalf("expected 2 user distros (filtering docker-desktop), got %d (%+v)", len(list), list)
	}
	if list[0].Name != "Ubuntu-24.04" || !list[0].Default || list[0].State != "Running" {
		t.Fatalf("unexpected first distro: %+v", list[0])
	}
	if list[1].Name != "Debian" || list[1].Default || list[1].State != "Stopped" {
		t.Fatalf("unexpected second distro: %+v", list[1])
	}
}

func TestParseFreeMemAndGPU(t *testing.T) {
	freeOut := "               total        used        free      shared  buff/cache   available\nMem:           11955         749       10800          26         180       10900\nSwap:           4096          12        4084\n"
	m := ParseFreeMem(freeOut)
	if m == nil || m.TotalMB != 11955 || m.UsedMB != 749 || m.SwapUsedMB != 12 {
		t.Fatalf("unexpected parsed memory: %+v", m)
	}
	g := ParseGPU("NVIDIA GeForce RTX 4060 Laptop GPU, 610.47, 10, 1599, 8188, 49")
	if g == nil || g.TempC != 49 || g.MemTotalMB != 8188 {
		t.Fatalf("unexpected parsed GPU: %+v", g)
	}
	if ParseGPU("") != nil {
		t.Fatal("expected nil GPU on empty output")
	}
}

func TestWSLConfigDynamicBounds(t *testing.T) {
	hw := config.HostHardware{TotalRAMGB: 16, MaxWSLMemGB: 14, LogicalCPUs: 8}
	bad := WSLConfigT{MemoryGB: 20, Processors: 4, SwapGB: 2, AutoMemoryReclaim: "gradual"}
	if _, err := FormatWSLConfigText(bad, hw); err == nil {
		t.Fatal("expected error when MemoryGB exceeds host MaxWSLMemGB")
	}
	good := WSLConfigT{MemoryGB: 8, Processors: 4, SwapGB: 2, LocalhostForwarding: true, AutoProxy: true, AutoMemoryReclaim: "gradual"}
	txt, err := FormatWSLConfigText(good, hw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	parsed := ParseWSLConfigText(txt, good)
	if parsed != good {
		t.Fatalf("roundtrip mismatch: got %+v want %+v", parsed, good)
	}
	if strings.Contains(txt, "sparseVhd") {
		t.Fatalf("did not expect sparseVhd in updated .wslconfig:\n%s", txt)
	}
}

func TestUpdateWSLConfigPreservesCustomSettings(t *testing.T) {
	hw := config.HostHardware{TotalRAMGB: 32, MaxWSLMemGB: 30, LogicalCPUs: 16}
	existing := `# user note
[wsl2]
memory=8GB
networkingMode=mirrored
dnsTunneling=true
kernel=C:\\custom\\bzImage

[user]
customFlag=1
`
	cfg := WSLConfigT{
		MemoryGB:            12,
		Processors:          8,
		SwapGB:              4,
		LocalhostForwarding: true,
		AutoProxy:           false,
		AutoMemoryReclaim:   "dropcache",
	}
	updated, err := UpdateWSLConfigText(existing, cfg, hw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"# user note",
		"memory=12GB",
		"processors=8",
		"networkingMode=mirrored",
		"dnsTunneling=true",
		`kernel=C:\\custom\\bzImage`,
		"[user]",
		"customFlag=1",
		"[experimental]",
		"autoMemoryReclaim=dropcache",
	} {
		if !strings.Contains(updated, want) {
			t.Fatalf("missing %q in updated .wslconfig:\n%s", want, updated)
		}
	}
	if strings.Contains(updated, "sparseVhd") {
		t.Fatalf("must not inject sparseVhd:\n%s", updated)
	}
}

func TestCleanWSLTextAndProcMeminfo(t *testing.T) {
	utf16BOM := "\xff\xfeU\x00b\x00u\x00n\x00t\x00u\x00\r\x00\n\x00"
	if got := CleanWSLText(utf16BOM); got != "Ubuntu\n" {
		t.Fatalf("UTF-16LE BOM cleanup mismatch: %q", got)
	}
	utf8BOM := "\xef\xbb\xbfhello\r\n"
	if got := CleanWSLText(utf8BOM); got != "hello\n" {
		t.Fatalf("UTF-8 BOM cleanup mismatch: %q", got)
	}

	meminfo := `MemTotal:       12288000 kB
MemFree:        10240000 kB
MemAvailable:   11264000 kB
Buffers:          262144 kB
Cached:           524288 kB
SReclaimable:     262144 kB
SwapTotal:       4194304 kB
SwapFree:        4063232 kB
`
	m := ParseProcMeminfo(meminfo)
	if m == nil || m.TotalMB != 12000 || m.BuffCacheMB != 1024 || m.UsedMB != 976 || m.SwapTotalMB != 4096 || m.SwapUsedMB != 128 {
		t.Fatalf("unexpected proc meminfo parse: %+v", m)
	}
}

func TestMatchKeepAliveCommandLine(t *testing.T) {
	if !matchKeepAliveCommandLine(`wsl.exe -d Ubuntu-24.04 --exec /bin/sleep infinity`, "Ubuntu-24.04") {
		t.Fatal("expected standard distro keep-alive match")
	}
	if !matchKeepAliveCommandLine(`"C:\Windows\System32\wsl.exe" --distribution "Ubuntu 24" --exec /bin/sleep infinity`, "Ubuntu 24") {
		t.Fatal("expected quoted spaced distro keep-alive match")
	}
	if matchKeepAliveCommandLine(`wsl.exe -d Ubuntu-24.04 --exec docker ps`, "Ubuntu-24.04") {
		t.Fatal("should not match non-keep-alive command")
	}
	if matchKeepAliveCommandLine(`wsl.exe -d Debian --exec sleep infinity`, "Ubuntu-24.04") {
		t.Fatal("should not match different distro")
	}
}

func TestDecodeUTF16BytesAndProcessSnapshot(t *testing.T) {
	raw := []byte{'w', 0, 's', 0, 'l', 0, '.', 0, 'e', 0, 'x', 0, 'e', 0}
	if got := decodeUTF16Bytes(raw); got != "wsl.exe" {
		t.Fatalf("unexpected utf16 decode: %q", got)
	}
	if got := decodeUTF16Bytes([]byte{'a', 0, 0, 0, 'b', 0}); got != "a" {
		t.Fatalf("expected null-terminated utf16 decode \"a\", got %q", got)
	}
	if got := decodeUTF16Bytes(nil); got != "" {
		t.Fatalf("expected empty decode, got %q", got)
	}

	_, liveWSLs, wslParents, ok := snapshotSystemProcesses()
	if !ok {
		t.Fatal("expected NtQuerySystemInformation SystemProcessInformation snapshot to succeed")
	}
	if liveWSLs == nil || wslParents == nil {
		t.Fatalf("expected non-nil liveWSLPIDs and wslParents maps: live=%v parents=%v", liveWSLs, wslParents)
	}
}

func TestKeepAliveCreationFlagsAvoidDetachedProcess(t *testing.T) {
	const (
		createNoWindow        = uint32(0x08000000)
		detachedProcess       = uint32(0x00000008)
		createNewProcessGroup = uint32(0x00000200)
	)
	attempts := keepAliveCreationFlagAttempts()
	if len(attempts) == 0 {
		t.Fatal("expected at least one CreationFlags attempt")
	}
	for i, flags := range attempts {
		if flags&createNoWindow == 0 {
			t.Fatalf("attempt %d missing CREATE_NO_WINDOW: 0x%x", i, flags)
		}
		if flags&createNewProcessGroup == 0 {
			t.Fatalf("attempt %d missing CREATE_NEW_PROCESS_GROUP: 0x%x", i, flags)
		}
		if flags&detachedProcess != 0 {
			t.Fatalf("attempt %d must NOT combine DETACHED_PROCESS with CREATE_NO_WINDOW: 0x%x", i, flags)
		}
	}
}

func TestSplitDuplicateKeepAlivePIDs(t *testing.T) {
	keep, dup := splitDuplicateKeepAlivePIDs(nil, nil)
	if len(keep) != 0 || len(dup) != 0 {
		t.Fatalf("expected empty slices on nil input, got keep=%v dup=%v", keep, dup)
	}

	keep, dup = splitDuplicateKeepAlivePIDs([]int{4001}, nil)
	if !reflect.DeepEqual(keep, []int{4001}) || len(dup) != 0 {
		t.Fatalf("single PID mismatch: keep=%v dup=%v", keep, dup)
	}

	// Single wrapper/child pair from Store/MSI WSL should be kept intact together.
	keep, dup = splitDuplicateKeepAlivePIDs([]int{41040, 39800, 41040}, map[int]int{41040: 39800})
	if !reflect.DeepEqual(keep, []int{39800, 41040}) || len(dup) != 0 {
		t.Fatalf("wrapper/child pair should not be split: keep=%v dup=%v", keep, dup)
	}

	// Two separate keep-alive process trees should keep the primary tree and return the second tree as duplicates.
	keep, dup = splitDuplicateKeepAlivePIDs(
		[]int{50001, 50000, 41040, 39800},
		map[int]int{41040: 39800, 50001: 50000},
	)
	if !reflect.DeepEqual(keep, []int{39800, 41040}) || !reflect.DeepEqual(dup, []int{50000, 50001}) {
		t.Fatalf("two-tree dedupe mismatch: keep=%v dup=%v", keep, dup)
	}

	// Defensive cycle guard must terminate even on crafted cyclic parent maps.
	keep, dup = splitDuplicateKeepAlivePIDs([]int{10, 20}, map[int]int{10: 20, 20: 10})
	if len(keep)+len(dup) != 2 {
		t.Fatalf("cycle guard failed to partition PIDs cleanly: keep=%v dup=%v", keep, dup)
	}
}

func TestPropagateKeepAliveChildren(t *testing.T) {
	live := map[int]bool{39800: true, 41040: true, 99999: true}
	parents := map[int]int{41040: 39800}
	known := map[int]string{39800: "Ubuntu-24.04"}
	inspected := map[int]bool{39800: true, 99999: true}

	propagateKeepAliveChildren(live, parents, known, inspected)
	if known[41040] != "Ubuntu-24.04" || !inspected[41040] {
		t.Fatalf("expected child 41040 to inherit distro and inspected state, got distro=%q inspected=%t", known[41040], inspected[41040])
	}
	if known[99999] != "" {
		t.Fatalf("unrelated PID should not receive keep-alive distro, got %q", known[99999])
	}
	matched, need := shouldScanKeepAlive(live, known, inspected, "Ubuntu-24.04", false, time.Time{}, time.Now())
	if need || len(matched) != 2 {
		t.Fatalf("expected 2 matched PIDs with no extra CIM scan, matched=%v need=%t", matched, need)
	}
}

func TestAssembleDistrosLocaleIndependent(t *testing.T) {
	allQuiet := ParseWSLQuietList("\xff\xfeU\x00b\x00u\x00n\x00t\x00u\x00-\x002\x004\x00.\x000\x004\x00\r\x00\n\x00M\x00y\x00 \x00D\x00e\x00b\x00i\x00a\x00n\x00\r\x00\n\x00d\x00o\x00c\x00k\x00e\x00r\x00-\x00d\x00e\x00s\x00k\x00t\x00o\x00p\x00\r\x00\n\x00")
	runningQuiet := ParseWSLQuietList("Ubuntu-24.04\n")
	reg := map[string]RegDistroInfo{
		"Ubuntu-24.04": {Name: "Ubuntu-24.04", Version: 2, Default: false},
		"My Debian":    {Name: "My Debian", Version: 2, Default: true},
	}
	list := AssembleDistros(append(allQuiet, "Localized status line with: colons"), runningQuiet, reg)
	if len(list) != 2 {
		t.Fatalf("expected 2 distros, got %d (%+v)", len(list), list)
	}
	if list[0].Name != "Ubuntu-24.04" || list[0].State != "Running" || list[0].Default {
		t.Fatalf("unexpected first distro: %+v", list[0])
	}
	if list[1].Name != "My Debian" || list[1].State != "Stopped" || !list[1].Default {
		t.Fatalf("unexpected second distro: %+v", list[1])
	}
}

func TestParseOverviewProbe(t *testing.T) {
	sample := `===IDENT===
alice|/home/alice
===PID1===
systemd
===MEM===
MemTotal:       16384000 kB
MemFree:        12288000 kB
Buffers:          524288 kB
Cached:           524288 kB
===GPU===
NVIDIA GeForce RTX 4060, 610.47, 5, 1024, 8188, 45
===DOCKER===
29.10.1|2|1|5
===DOCKER_OK===
1
===VOLS===
3
`
	ident, pid1, mem, gpu, hasGPU, dockerLine, ok, vols, hasVols := parseOverviewProbe(sample)
	if ident.User != "alice" || ident.Home != "/home/alice" || pid1 != "systemd" {
		t.Fatalf("unexpected ident/pid1: %+v pid1=%q", ident, pid1)
	}
	if mem == nil || mem.TotalMB != 16000 || !hasGPU || gpu == nil || gpu.TempC != 45 {
		t.Fatalf("unexpected mem/gpu: mem=%+v gpu=%+v hasGPU=%t", mem, gpu, hasGPU)
	}
	if !ok || dockerLine != "29.10.1|2|1|5" || !hasVols || vols != 3 {
		t.Fatalf("unexpected docker output ok=%t line=%q vols=%d hasVols=%t", ok, dockerLine, vols, hasVols)
	}
}

func TestShouldScanKeepAliveSkipsInspectedTerminals(t *testing.T) {
	now := time.Now()
	known := map[int]string{}
	inspected := map[int]bool{}

	// Case 1: uninspected interactive wsl.exe PID triggers scan
	matched, need := shouldScanKeepAlive(map[int]bool{4001: true}, known, inspected, "Ubuntu-24.04", false, time.Time{}, now)
	if len(matched) != 0 || !need {
		t.Fatalf("expected initial uninspected PID to trigger scan, matched=%v need=%t", matched, need)
	}

	// Case 2: once PID 4001 is marked inspected, even 10 minutes later no PowerShell scan runs
	inspected[4001] = true
	matched, need = shouldScanKeepAlive(map[int]bool{4001: true}, known, inspected, "Ubuntu-24.04", false, now.Add(-10*time.Minute), now)
	if len(matched) != 0 || need {
		t.Fatalf("expected inspected terminal PID to skip periodic scan, matched=%v need=%t", matched, need)
	}

	// Case 3: new uninspected PID 5002 (>10s after last scan) triggers scan
	matched, need = shouldScanKeepAlive(map[int]bool{4001: true, 5002: true}, known, inspected, "Ubuntu-24.04", false, now.Add(-15*time.Second), now)
	if len(matched) != 0 || !need {
		t.Fatalf("expected new uninspected PID to trigger scan, matched=%v need=%t", matched, need)
	}

	// Case 4: exited PID 4001 is pruned from inspected
	matched, need = shouldScanKeepAlive(map[int]bool{}, known, inspected, "Ubuntu-24.04", false, now, now)
	if need || inspected[4001] {
		t.Fatalf("expected exited PID pruned and no scan, need=%t inspected=%v", need, inspected)
	}

	// Case 5: forceScan always triggers
	_, need = shouldScanKeepAlive(map[int]bool{}, known, inspected, "Ubuntu-24.04", true, now, now)
	if !need {
		t.Fatal("expected forceScan=true to trigger scan")
	}
}

func TestParseWSLConfigCommentsSectionsAndUnits(t *testing.T) {
	base := WSLConfigT{MemoryGB: 16, Processors: 8, SwapGB: 4, LocalhostForwarding: true, AutoProxy: false, AutoMemoryReclaim: "gradual"}
	raw := `
[wsl2]
memory=8192MB # 8 GiB in MB
processors=6 ; half cores
swap=0 # disable swap

[other]
processors=1
memory=2G

[experimental]
autoMemoryReclaim=dropcache ; reclaim fast
`
	got := ParseWSLConfigText(raw, base)
	if got.MemoryGB != 8 || got.Processors != 6 || got.SwapGB != 0 || got.AutoMemoryReclaim != "dropcache" {
		t.Fatalf("unexpected parsed .wslconfig: %+v", got)
	}
	if mg := ParseWSLConfigText("[wsl2]\nmemory=10G\n", base); mg.MemoryGB != 10 {
		t.Fatalf("expected 10G -> 10 GB, got %d", mg.MemoryGB)
	}
}

func TestExpandWinEnvVars(t *testing.T) {
	t.Setenv("TEST_WSL_ROOT", `D:\WSLStore`)
	if got := expandWinEnvVars(`%TEST_WSL_ROOT%\LocalState`); got != `D:\WSLStore\LocalState` {
		t.Fatalf("unexpected env expansion: %q", got)
	}
	if got := expandWinEnvVars(`%UNSET_VAR_12345%\x`); got != `%UNSET_VAR_12345%\x` {
		t.Fatalf("unset var should remain intact, got %q", got)
	}
}

func TestUpdateWSLConfSystemdPreservesSections(t *testing.T) {
	existing := `# keep comment
[automount]
enabled=true
options="metadata,umask=22,fmask=11"

[boot]
systemd=false
command=echo hi

[user]
default=alice
`
	updated := UpdateWSLConfSystemd(existing)
	for _, want := range []string{
		"# keep comment",
		"[automount]",
		`options="metadata,umask=22,fmask=11"`,
		"systemd=true",
		"command=echo hi",
		"[user]",
		"default=alice",
	} {
		if !strings.Contains(updated, want) {
			t.Fatalf("missing %q in updated /etc/wsl.conf:\n%s", want, updated)
		}
	}
	if strings.Contains(updated, "systemd=false") {
		t.Fatalf("systemd=false should be replaced:\n%s", updated)
	}

	minimal := UpdateWSLConfSystemd("[user]\ndefault=bob\n")
	if !strings.Contains(minimal, "[boot]\nsystemd=true\n") || !strings.Contains(minimal, "default=bob") {
		t.Fatalf("unexpected minimal /etc/wsl.conf:\n%s", minimal)
	}
}

func TestParseOnlineDistros(t *testing.T) {
	sample := "\xef\xbb\xbf以下是可安装的有效分发的列表。\n使用 'wsl.exe --install <Distro>' 安装。\n\nNAME                            FRIENDLY NAME\nUbuntu-26.04                    Ubuntu 26.04 LTS\nUbuntu-24.04                    Ubuntu 24.04 LTS\nDebian                          Debian GNU/Linux\narchlinux                       Arch Linux\nFedoraLinux-45                  Fedora Linux 45\nOracleLinux_9_5                 Oracle Linux 9.5\n"
	got := ParseOnlineDistros(sample)
	if len(got) != 6 {
		t.Fatalf("expected 6 parsed online distros, got %d (%+v)", len(got), got)
	}
	if got[0].Name != "Ubuntu-26.04" || got[3].Name != "archlinux" || got[4].Name != "FedoraLinux-45" || got[5].Name != "OracleLinux_9_5" {
		t.Fatalf("unexpected parsed distros: %+v", got)
	}
	for _, s := range []struct {
		name string
		body string
	}{
		{"readWSLConfScript", readWSLConfScript},
		{"writeWSLConfScript", writeWSLConfScript},
	} {
		if !strings.Contains(s.body, "-L /etc/wsl.conf") || !strings.Contains(s.body, "exit 1") {
			t.Fatalf("%s missing symlink guard", s.name)
		}
	}
}
