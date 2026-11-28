package security

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unsafe"
)

var (
	advapi32ACL                          = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSecurityDescriptorW = advapi32ACL.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl        = advapi32ACL.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW            = advapi32ACL.NewProc("SetNamedSecurityInfoW")
	kernel32ACL                          = syscall.NewLazyDLL("kernel32.dll")
	procLocalFree                        = kernel32ACL.NewProc("LocalFree")
)

var reHexToken64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func currentUserSIDString() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String()
}

// RestrictPathToCurrentUser locks a directory or file DACL so only SYSTEM,
// Builtin Administrators, and the current interactive user have access.
func RestrictPathToCurrentUser(targetPath string) error {
	sidStr, err := currentUserSIDString()
	if err != nil {
		return err
	}
	// D:P disables inheritance from parent directories; OICI propagates inside state directories.
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + sidStr + ")"
	sddlUTF16, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	pathUTF16, err := syscall.UTF16PtrFromString(targetPath)
	if err != nil {
		return err
	}

	const (
		sddlRevision1               = 1
		seFileObject                = 1
		daclSecurityInformation     = 0x00000004
		protectedDaclSecurityInfo   = 0x80000000
	)
	var sd uintptr
	r, _, callErr := procConvertStringSecurityDescriptorW.Call(
		uintptr(unsafe.Pointer(sddlUTF16)),
		uintptr(sddlRevision1),
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r == 0 || sd == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return callErr
		}
		return errors.New("ConvertStringSecurityDescriptorToSecurityDescriptorW failed")
	}
	defer func() {
		_, _, _ = procLocalFree.Call(sd)
	}()

	var present, defaulted int32
	var dacl uintptr
	r, _, callErr = procGetSecurityDescriptorDacl.Call(
		sd,
		uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&defaulted)),
	)
	if r == 0 || present == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return callErr
		}
		return errors.New("GetSecurityDescriptorDacl failed")
	}

	ret, _, _ := procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathUTF16)),
		uintptr(seFileObject),
		uintptr(daclSecurityInformation|protectedDaclSecurityInfo),
		0, 0, dacl, 0,
	)
	if ret != 0 {
		return syscall.Errno(ret)
	}
	return nil
}

func RuntimeStateDir() (string, error) {
	base := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if base == "" {
		if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
			base = cfgDir
		} else if home, err := os.UserHomeDir(); err == nil && home != "" {
			base = home
		} else {
			return "", errors.New("unable to locate local appdata directory")
		}
	}
	dir := filepath.Join(base, "light-docker-manager")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if err := RestrictPathToCurrentUser(dir); err != nil {
		return "", err
	}
	return dir, nil
}

func GenerateRandomToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

func writeRestrictedFileAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, filepath.Base(targetPath)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpName, 0600)
	if err := RestrictPathToCurrentUser(tmpName); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return RestrictPathToCurrentUser(targetPath)
}

// LoadOrCreateSessionToken returns a persistent per-user 256-bit hex session token
// protected by a strict Windows user DACL so sibling Windows accounts cannot read it.
func LoadOrCreateSessionToken() (token string, tokenPath string, err error) {
	dir, err := RuntimeStateDir()
	if err != nil {
		return "", "", err
	}
	tokenPath = filepath.Join(dir, "session.token")
	if raw, readErr := os.ReadFile(tokenPath); readErr == nil {
		tok := strings.TrimSpace(string(raw))
		if reHexToken64.MatchString(tok) {
			if aclErr := RestrictPathToCurrentUser(tokenPath); aclErr == nil {
				return tok, tokenPath, nil
			}
		}
	}
	tok := GenerateRandomToken()
	if tok == "" {
		return "", "", errors.New("failed to generate random session token")
	}
	if err := writeRestrictedFileAtomic(tokenPath, []byte(tok+"\n")); err != nil {
		return "", "", err
	}
	return tok, tokenPath, nil
}

type instanceInfo struct {
	Addr string `json:"addr"`
	PID  int    `json:"pid"`
}

func SaveInstanceInfo(addr string) {
	dir, err := RuntimeStateDir()
	if err != nil {
		return
	}
	b, err := json.Marshal(instanceInfo{Addr: addr, PID: os.Getpid()})
	if err != nil {
		return
	}
	_ = writeRestrictedFileAtomic(filepath.Join(dir, "instance.json"), append(b, '\n'))
}

func LoadInstanceAddr() string {
	dir, err := RuntimeStateDir()
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(dir, "instance.json"))
	if err != nil {
		return ""
	}
	var info instanceInfo
	if json.Unmarshal(b, &info) != nil {
		return ""
	}
	if _, _, ok := IsLoopbackListenAddr(info.Addr); !ok {
		return ""
	}
	return info.Addr
}
