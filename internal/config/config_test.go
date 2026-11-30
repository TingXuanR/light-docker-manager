package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestExpandPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no user home dir available")
	}
	got := ExpandPath("~/Documents/DockerBackups")
	want := filepath.Join(home, "Documents", "DockerBackups")
	if got != want {
		t.Fatalf("ExpandPath mismatch: got %q, want %q", got, want)
	}
}

func TestConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	backupDir := filepath.Join(dir, "backups")
	composeRoot := filepath.Join(dir, "compose")

	cfg := AppConfig{
		DockerContext:   "orbstack",
		ComposeRoots:    []string{composeRoot, composeRoot},
		BackupDir:       backupDir,
		ListenAddr:      "127.0.0.1:19877",
		AutoExitMinutes: 15,
	}
	if err := SaveTo(cfgPath, cfg); err != nil {
		t.Fatalf("SaveTo failed: %v", err)
	}
	loaded, err := LoadFrom(cfgPath)
	if err != nil {
		t.Fatalf("LoadFrom failed: %v", err)
	}
	if loaded.DockerContext != "orbstack" {
		t.Fatalf("expected DockerContext orbstack, got %q", loaded.DockerContext)
	}
	if len(loaded.ComposeRoots) != 1 || loaded.ComposeRoots[0] != composeRoot {
		t.Fatalf("expected deduplicated ComposeRoots, got %+v", loaded.ComposeRoots)
	}
	if loaded.BackupDir != backupDir || loaded.ListenAddr != "127.0.0.1:19877" || loaded.AutoExitMinutes != 15 {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	if _, err := ValidateAppConfig(AppConfig{
		BackupDir:       backupDir,
		ListenAddr:      "127.0.0.1:19877",
		AutoExitMinutes: -5,
	}); err == nil {
		t.Fatal("expected negative AutoExitMinutes to fail validation")
	}
}

func TestValidateAppConfigRejectsUnsafeListenAddr(t *testing.T) {
	dir := t.TempDir()
	_, err := ValidateAppConfig(AppConfig{
		BackupDir:  filepath.Join(dir, "backups"),
		ListenAddr: "0.0.0.0:19876",
	})
	if err == nil {
		t.Fatal("expected non-loopback listenAddr to fail")
	}
}

func TestDetectHostHardware(t *testing.T) {
	hw := DetectHostHardware()
	if hw.CPUCores != runtime.NumCPU() || hw.CPUCores <= 0 {
		t.Fatalf("unexpected CPUCores: %+v", hw)
	}
}

func TestPortableCandidateRejectsAppBundle(t *testing.T) {
	if isPortableDirCandidate("/Applications/Light Docker Manager.app/Contents/MacOS") {
		t.Fatal("expected .app bundle internal directory not to be treated as portable config dir")
	}
}
