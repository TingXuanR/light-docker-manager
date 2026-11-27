package security

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// RuntimeStateDir returns the private per-user runtime state directory with 0700 permissions.
// On macOS this resolves to ~/Library/Application Support/DockerManager.
func RuntimeStateDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		home, herr := os.UserHomeDir()
		if herr != nil || strings.TrimSpace(home) == "" {
			return "", fmt.Errorf("cannot locate user config directory: %w", err)
		}
		if runtime.GOOS == "darwin" {
			base = filepath.Join(home, "Library", "Application Support")
		} else {
			base = filepath.Join(home, ".config")
		}
	}
	dir := filepath.Join(base, "DockerManager")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	_ = os.Chmod(dir, 0700)
	return dir, nil
}

// GenerateRandomToken generates a 256-bit cryptographically random hex token.
func GenerateRandomToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func writeRestrictedFileAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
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
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	_ = os.Chmod(targetPath, 0600)
	return nil
}

// LoadOrCreateSessionToken loads or creates the persistent loopback API session token.
func LoadOrCreateSessionToken() (string, string, error) {
	dir, err := RuntimeStateDir()
	if err != nil {
		return "", "", err
	}
	tokenPath := filepath.Join(dir, "session.token")
	if b, err := os.ReadFile(tokenPath); err == nil {
		existing := strings.TrimSpace(string(b))
		if len(existing) >= 32 {
			_ = os.Chmod(tokenPath, 0600)
			return existing, tokenPath, nil
		}
	}
	token, err := GenerateRandomToken()
	if err != nil {
		return "", "", err
	}
	if err := writeRestrictedFileAtomic(tokenPath, []byte(token+"\n")); err != nil {
		return "", "", err
	}
	return token, tokenPath, nil
}

type instanceInfo struct {
	Addr string `json:"addr"`
	PID  int    `json:"pid"`
}

// SaveInstanceInfo records the currently listening loopback address for single-instance reuse.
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

// LoadInstanceAddr reads the last recorded loopback listen address if valid.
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
