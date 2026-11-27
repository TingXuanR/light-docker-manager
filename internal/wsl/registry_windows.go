package wsl

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

type RegDistroInfo struct {
	Name       string
	BasePath   string
	VHDXPath   string
	DriveRoot  string
	Version    uint32
	DefaultUID uint32
	Default    bool
}

var (
	advapi32         = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyEx = advapi32.NewProc("RegOpenKeyExW")
	procRegEnumKeyEx = advapi32.NewProc("RegEnumKeyExW")
	procRegQueryVal  = advapi32.NewProc("RegQueryValueExW")
	procRegCloseKey  = advapi32.NewProc("RegCloseKey")
)

const (
	hkeyCurrentUser = uintptr(0x80000001)
	keyRead         = 0x20019
	regSZ           = 1
	regExpandSZ     = 2
	regDword        = 4
)

func regOpenKey(root uintptr, subKey string) (uintptr, error) {
	p, err := syscall.UTF16PtrFromString(subKey)
	if err != nil {
		return 0, err
	}
	var handle uintptr
	r, _, _ := procRegOpenKeyEx.Call(root, uintptr(unsafe.Pointer(p)), 0, keyRead, uintptr(unsafe.Pointer(&handle)))
	if r != 0 {
		return 0, syscall.Errno(r)
	}
	return handle, nil
}

func regCloseKey(h uintptr) {
	if h != 0 {
		_, _, _ = procRegCloseKey.Call(h)
	}
}

func expandWinEnvVars(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '%' {
			out.WriteByte(s[i])
			i++
			continue
		}
		end := strings.IndexByte(s[i+1:], '%')
		if end <= 0 {
			out.WriteByte(s[i])
			i++
			continue
		}
		name := s[i+1 : i+1+end]
		if val := os.Getenv(name); val != "" {
			out.WriteString(val)
		} else {
			out.WriteString(s[i : i+1+end+1])
		}
		i += end + 2
	}
	return out.String()
}

func regQueryString(h uintptr, name string) (string, bool) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false
	}
	var valType, size uint32
	r, _, _ := procRegQueryVal.Call(h, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&valType)), 0, uintptr(unsafe.Pointer(&size)))
	if r != 0 || (valType != regSZ && valType != regExpandSZ) || size < 2 {
		return "", false
	}
	buf := make([]uint16, size/2+1)
	r, _, _ = procRegQueryVal.Call(h, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&valType)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return "", false
	}
	val := syscall.UTF16ToString(buf)
	if valType == regExpandSZ {
		val = expandWinEnvVars(val)
	}
	return val, true
}

func regQueryDword(h uintptr, name string) (uint32, bool) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, false
	}
	var valType uint32
	var val uint32
	size := uint32(4)
	r, _, _ := procRegQueryVal.Call(h, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&valType)), uintptr(unsafe.Pointer(&val)), uintptr(unsafe.Pointer(&size)))
	if r != 0 || valType != regDword {
		return 0, false
	}
	return val, true
}

// ReadLxssRegistry enumerates HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss
// and returns distro metadata keyed by DistributionName.
func ReadLxssRegistry() map[string]RegDistroInfo {
	out := map[string]RegDistroInfo{}
	root, err := regOpenKey(hkeyCurrentUser, `Software\Microsoft\Windows\CurrentVersion\Lxss`)
	if err != nil {
		return out
	}
	defer regCloseKey(root)

	defaultGUID, _ := regQueryString(root, "DefaultDistribution")

	for idx := uint32(0); idx < 128; idx++ {
		var nameBuf [256]uint16
		nameLen := uint32(len(nameBuf))
		r, _, _ := procRegEnumKeyEx.Call(root, uintptr(idx), uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)), 0, 0, 0, 0)
		if r != 0 {
			break
		}
		subName := syscall.UTF16ToString(nameBuf[:nameLen])
		subKey, err := regOpenKey(root, subName)
		if err != nil {
			continue
		}
		distroName, ok := regQueryString(subKey, "DistributionName")
		basePath, _ := regQueryString(subKey, "BasePath")
		ver, _ := regQueryDword(subKey, "Version")
		uid, _ := regQueryDword(subKey, "DefaultUid")
		regCloseKey(subKey)
		if !ok || distroName == "" {
			continue
		}
		cleanBase := strings.TrimPrefix(basePath, `\\?\`)
		vhdx := ""
		driveRoot := ""
		if cleanBase != "" {
			vhdx = findVHDXInDir(cleanBase)
			if len(cleanBase) >= 2 && cleanBase[1] == ':' {
				driveRoot = strings.ToUpper(cleanBase[:2]) + `\`
			}
		}
		out[distroName] = RegDistroInfo{
			Name:       distroName,
			BasePath:   cleanBase,
			VHDXPath:   vhdx,
			DriveRoot:  driveRoot,
			Version:    ver,
			DefaultUID: uid,
			Default:    defaultGUID != "" && strings.EqualFold(subName, defaultGUID),
		}
	}
	return out
}

func findVHDXInDir(dir string) string {
	def := filepath.Join(dir, "ext4.vhdx")
	if _, err := os.Stat(def); err == nil {
		return def
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".vhdx") {
				return filepath.Join(dir, e.Name())
			}
		}
	}
	return def
}
