package wsl

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	systemProcessInformationClass = 5
	statusInfoLengthMismatch      = 0xC0000004
)

var (
	ntdll                        = syscall.NewLazyDLL("ntdll.dll")
	procNtQuerySystemInformation = ntdll.NewProc("NtQuerySystemInformation")
)

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        uintptr
}

type systemProcessInformation struct {
	NextEntryOffset              uint32
	NumberOfThreads              uint32
	WorkingSetPrivateSize        int64
	HardFaultCount               uint32
	NumberOfThreadsHighWatermark uint32
	CycleTime                    uint64
	CreateTime                   int64
	UserTime                     int64
	KernelTime                   int64
	ImageName                    unicodeString
	BasePriority                 int32
	UniqueProcessID              uintptr
	InheritedFromUniqueProcessID uintptr
	HandleCount                  uint32
	SessionID                    uint32
	UniqueProcessKey             uintptr
	PeakVirtualSize              uintptr
	VirtualSize                  uintptr
	PageFaultCount               uint32
	PeakWorkingSetSize           uintptr
	WorkingSetSize               uintptr
}

type winMetrics struct {
	VmmemMB       float64     `json:"vmmemMb"`
	KeepAlivePIDs []int       `json:"keepAlivePids"`
	WSLParentPIDs map[int]int `json:"-"`
}

var (
	keepAliveMu       sync.Mutex
	knownKeepAlive    = map[int]string{}
	inspectedWSLPIDs  = map[int]bool{}
	lastKeepAliveScan time.Time
)

func registerKeepAlivePID(pid int, distro string) {
	if pid <= 0 || distro == "" {
		return
	}
	keepAliveMu.Lock()
	knownKeepAlive[pid] = distro
	inspectedWSLPIDs[pid] = true
	keepAliveMu.Unlock()
}

func forgetKeepAlivePID(pid int) {
	if pid <= 0 {
		return
	}
	keepAliveMu.Lock()
	delete(knownKeepAlive, pid)
	delete(inspectedWSLPIDs, pid)
	keepAliveMu.Unlock()
}

func clearKeepAliveForDistro(distro string) {
	if distro == "" {
		return
	}
	keepAliveMu.Lock()
	for pid, d := range knownKeepAlive {
		if strings.EqualFold(d, distro) {
			delete(knownKeepAlive, pid)
		}
	}
	inspectedWSLPIDs = map[int]bool{}
	lastKeepAliveScan = time.Time{}
	keepAliveMu.Unlock()
}

func decodeUTF16Bytes(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return syscall.UTF16ToString(u16)
}

var procBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 512*1024)
		return &b
	},
}

func snapshotSystemProcesses() (vmmemMB float64, liveWSLPIDs map[int]bool, wslParents map[int]int, ok bool) {
	const maxBufSize = uint32(16 * 1024 * 1024)

	bp := procBufPool.Get().(*[]byte)
	buf := *bp
	defer func() {
		if cap(buf) <= 4*1024*1024 {
			*bp = buf
			procBufPool.Put(bp)
		}
	}()

	bufSize := uint32(cap(buf))
	if bufSize < 512*1024 {
		bufSize = 512 * 1024
		buf = make([]byte, bufSize)
	}
	buf = buf[:bufSize]

	queried := false
	for bufSize <= maxBufSize {
		if uint32(cap(buf)) < bufSize {
			buf = make([]byte, bufSize)
		} else {
			buf = buf[:bufSize]
		}
		var retLen uint32
		r1, _, _ := procNtQuerySystemInformation.Call(
			uintptr(systemProcessInformationClass),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(bufSize),
			uintptr(unsafe.Pointer(&retLen)),
		)
		if r1 == 0 {
			queried = true
			break
		}
		if uint32(r1) == statusInfoLengthMismatch {
			if retLen > bufSize && retLen <= maxBufSize {
				bufSize = retLen + 64*1024
			} else {
				bufSize *= 2
			}
			continue
		}
		return 0, nil, nil, false
	}
	if !queried || len(buf) == 0 {
		return 0, nil, nil, false
	}

	liveWSLPIDs = map[int]bool{}
	wslParents = map[int]int{}
	var vmmemBytes uint64
	offset := uintptr(0)
	baseAddr := uintptr(unsafe.Pointer(&buf[0]))
	bufLen := uintptr(len(buf))
	structSize := unsafe.Sizeof(systemProcessInformation{})

	for offset+structSize <= bufLen {
		entry := (*systemProcessInformation)(unsafe.Pointer(&buf[offset]))
		var name string
		if entry.ImageName.Buffer >= baseAddr && entry.ImageName.Length > 0 {
			rel := entry.ImageName.Buffer - baseAddr
			byteLen := uintptr(entry.ImageName.Length)
			if rel < bufLen && byteLen <= bufLen-rel && byteLen < 1024 {
				name = decodeUTF16Bytes(buf[rel : rel+byteLen])
			}
		}
		lower := strings.ToLower(name)
		switch lower {
		case "vmmemwsl", "vmmemwsl.exe", "vmmem", "vmmem.exe":
			vmmemBytes += uint64(entry.WorkingSetSize)
		case "wsl.exe", "wsl":
			if pid := int(entry.UniqueProcessID); pid > 0 {
				liveWSLPIDs[pid] = true
				if ppid := int(entry.InheritedFromUniqueProcessID); ppid > 0 {
					wslParents[pid] = ppid
				}
			}
		}
		if entry.NextEntryOffset == 0 {
			break
		}
		next := offset + uintptr(entry.NextEntryOffset)
		if next <= offset {
			break
		}
		offset = next
	}

	return round1(float64(vmmemBytes) / (1024 * 1024)), liveWSLPIDs, wslParents, true
}

var cimFlight singleflight[map[int]string]

func scanKeepAliveViaCIM(ctx context.Context) map[int]string {
	return cimFlight.Do("cim", func() map[int]string {
		const psCmd = `@(Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" -ErrorAction SilentlyContinue | Select-Object ProcessId,CommandLine) | ConvertTo-Json -Compress`
		out, err := RunHidden(ctx, 5*time.Second, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psCmd)
		if err != nil {
			return nil
		}
		raw := strings.TrimSpace(out)
		if raw == "" || raw == "null" {
			return map[int]string{}
		}
		type cimRow struct {
			ProcessID   int    `json:"ProcessId"`
			CommandLine string `json:"CommandLine"`
		}
		var rows []cimRow
		if strings.HasPrefix(raw, "[") {
			_ = json.Unmarshal([]byte(raw), &rows)
		} else if strings.HasPrefix(raw, "{") {
			var single cimRow
			if json.Unmarshal([]byte(raw), &single) == nil {
				rows = append(rows, single)
			}
		}
		res := map[int]string{}
		for _, row := range rows {
			if row.ProcessID <= 0 {
				continue
			}
			if d, ok := extractKeepAliveDistro(row.CommandLine); ok {
				res[row.ProcessID] = d
			}
		}
		return res
	})
}

func extractKeepAliveDistro(cmdLine string) (string, bool) {
	lower := strings.ToLower(cmdLine)
	if !strings.Contains(lower, "sleep") || !strings.Contains(lower, "infinity") {
		return "", false
	}
	args := splitWindowsArgs(cmdLine)
	for i := 0; i < len(args); i++ {
		if (args[i] == "-d" || args[i] == "--distribution") && i+1 < len(args) {
			return args[i+1], true
		}
		if strings.HasPrefix(args[i], "--distribution=") {
			return strings.TrimPrefix(args[i], "--distribution="), true
		}
	}
	return "", false
}

func matchKeepAliveCommandLine(cmdLine, distro string) bool {
	if distro == "" {
		return false
	}
	d, ok := extractKeepAliveDistro(cmdLine)
	if !ok {
		return false
	}
	return strings.EqualFold(d, distro)
}

func splitWindowsArgs(cmd string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	hasToken := false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if c == '"' {
			inQuote = !inQuote
			hasToken = true
			continue
		}
		if !inQuote && (c == ' ' || c == '\t') {
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(c)
		hasToken = true
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args
}

func shouldScanKeepAlive(liveWSLPIDs map[int]bool, known map[int]string, inspected map[int]bool, distro string, forceScan bool, lastScan, now time.Time) ([]int, bool) {
	for pid := range known {
		if !liveWSLPIDs[pid] {
			delete(known, pid)
		}
	}
	for pid := range inspected {
		if !liveWSLPIDs[pid] {
			delete(inspected, pid)
		}
	}
	var matched []int
	for pid, d := range known {
		if strings.EqualFold(d, distro) {
			matched = append(matched, pid)
		}
	}
	hasUninspected := false
	for pid := range liveWSLPIDs {
		if !inspected[pid] {
			hasUninspected = true
			break
		}
	}
	needScan := forceScan || (len(matched) == 0 && hasUninspected && (lastScan.IsZero() || now.Sub(lastScan) >= 10*time.Second))
	return matched, needScan
}

func propagateKeepAliveChildren(liveWSLPIDs map[int]bool, parentByPID map[int]int, known map[int]string, inspected map[int]bool) {
	if len(liveWSLPIDs) == 0 || len(parentByPID) == 0 || len(known) == 0 {
		return
	}
	// Store/MSI WSL spawns System32\wsl.exe -> Program Files\WSL\wsl.exe; inherit
	// the tracked keep-alive distro across parent/child links to avoid extra CIM scans.
	for {
		added := false
		for pid := range liveWSLPIDs {
			if pid <= 0 || known[pid] != "" {
				continue
			}
			ppid := parentByPID[pid]
			if ppid > 0 && known[ppid] != "" {
				known[pid] = known[ppid]
				inspected[pid] = true
				added = true
			}
		}
		if !added {
			return
		}
	}
}

func splitDuplicateKeepAlivePIDs(pids []int, parentByPID map[int]int) (keep, duplicates []int) {
	inSet := make(map[int]bool, len(pids))
	var unique []int
	for _, pid := range pids {
		if pid <= 0 || inSet[pid] {
			continue
		}
		inSet[pid] = true
		unique = append(unique, pid)
	}
	if len(unique) == 0 {
		return nil, nil
	}
	sort.Ints(unique)

	rootOf := make(map[int]int, len(unique))
	rootSeen := map[int]bool{}
	var roots []int
	for _, pid := range unique {
		cur := pid
		visited := map[int]bool{cur: true}
		for {
			ppid := parentByPID[cur]
			if ppid <= 0 || !inSet[ppid] || visited[ppid] {
				break
			}
			visited[ppid] = true
			cur = ppid
		}
		rootOf[pid] = cur
		if !rootSeen[cur] {
			rootSeen[cur] = true
			roots = append(roots, cur)
		}
	}
	sort.Ints(roots)
	primaryRoot := roots[0]
	for _, pid := range unique {
		if rootOf[pid] == primaryRoot {
			keep = append(keep, pid)
		} else {
			duplicates = append(duplicates, pid)
		}
	}
	return keep, duplicates
}

func getWindowsProcessMetrics(ctx context.Context, distro string, forceScan bool) winMetrics {
	vmmemMB, liveWSLPIDs, wslParents, ok := snapshotSystemProcesses()
	if !ok {
		return winMetrics{}
	}

	now := time.Now()
	keepAliveMu.Lock()
	propagateKeepAliveChildren(liveWSLPIDs, wslParents, knownKeepAlive, inspectedWSLPIDs)
	matched, needScan := shouldScanKeepAlive(liveWSLPIDs, knownKeepAlive, inspectedWSLPIDs, distro, forceScan, lastKeepAliveScan, now)
	keepAliveMu.Unlock()

	if needScan {
		scanned := scanKeepAliveViaCIM(ctx)
		keepAliveMu.Lock()
		lastKeepAliveScan = time.Now()
		if scanned != nil {
			knownKeepAlive = scanned
			for pid := range liveWSLPIDs {
				inspectedWSLPIDs[pid] = true
			}
			propagateKeepAliveChildren(liveWSLPIDs, wslParents, knownKeepAlive, inspectedWSLPIDs)
		}
		matched = matched[:0]
		for pid, d := range knownKeepAlive {
			if strings.EqualFold(d, distro) && liveWSLPIDs[pid] {
				matched = append(matched, pid)
			}
		}
		keepAliveMu.Unlock()
	}

	sort.Ints(matched)
	return winMetrics{
		VmmemMB:       vmmemMB,
		KeepAlivePIDs: matched,
		WSLParentPIDs: wslParents,
	}
}
