package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWinToWSLPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`D:\WSL\backup`, `/mnt/d/WSL/backup`},
		{`\\?\C:\Users\Alice\AppData\Roaming\mgr\backup`, `/mnt/c/Users/Alice/AppData/Roaming/mgr/backup`},
		{`E:\`, `/mnt/e`},
	}
	for _, c := range cases {
		got, err := WinToWSLPath(c.in)
		if err != nil || got != c.want {
			t.Fatalf("WinToWSLPath(%q) = (%q, %v), want %q", c.in, got, err, c.want)
		}
	}
	if _, err := WinToWSLPath(`\\server\share\dir`); err == nil {
		t.Fatal("expected UNC path to fail WinToWSLPath")
	}
}

func TestConfigRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "config.json")

	cfg := LoadFrom(path)
	if len(cfg.ComposeRoots) != 1 || cfg.ComposeRoots[0] != "~/docker" {
		t.Fatalf("unexpected default composeRoots: %+v", cfg.ComposeRoots)
	}

	cfg.SelectedDistro = "Debian"
	cfg.ComposeRoots = []string{"~/docker", "/opt/stacks"}
	cfg.BackupDir = filepath.Join(tmp, "my-backups")
	cfg.AutoExitMinutes = 15
	cfg.AutoSleepMinutes = 30
	if err := SaveTo(path, cfg); err != nil {
		t.Fatalf("SaveTo failed: %v", err)
	}

	reloaded := LoadFrom(path)
	if reloaded.SelectedDistro != "Debian" || len(reloaded.ComposeRoots) != 2 || reloaded.BackupDir != cfg.BackupDir || reloaded.AutoExitMinutes != 15 || reloaded.AutoSleepMinutes != 30 {
		t.Fatalf("reloaded mismatch: %+v", reloaded)
	}

	for _, badLifecycle := range []AppConfig{
		{ListenAddr: "127.0.0.1:19876", BackupDir: cfg.BackupDir, ComposeRoots: []string{"~/docker"}, AutoExitMinutes: -1},
		{ListenAddr: "127.0.0.1:19876", BackupDir: cfg.BackupDir, ComposeRoots: []string{"~/docker"}, AutoExitMinutes: 2000},
		{ListenAddr: "127.0.0.1:19876", BackupDir: cfg.BackupDir, ComposeRoots: []string{"~/docker"}, AutoSleepMinutes: 3},
		{ListenAddr: "127.0.0.1:19876", BackupDir: cfg.BackupDir, ComposeRoots: []string{"~/docker"}, AutoSleepMinutes: -1},
	} {
		if err := SaveTo(path, badLifecycle); err == nil {
			t.Fatalf("expected SaveTo to reject invalid lifecycle config %+v", badLifecycle)
		}
	}

	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file: %s", e.Name())
		}
	}

	bad := AppConfig{
		ListenAddr:   "0.0.0.0:19876",
		BackupDir:    cfg.BackupDir,
		ComposeRoots: []string{"~/docker"},
	}
	if err := ValidateAppConfig(bad); err == nil {
		t.Fatal("expected ValidateAppConfig to reject non-loopback listenAddr")
	}

	tooManyRoots := AppConfig{
		ListenAddr:   "127.0.0.1:19876",
		BackupDir:    cfg.BackupDir,
		ComposeRoots: make([]string, MaxComposeRoots+1),
	}
	for i := range tooManyRoots.ComposeRoots {
		tooManyRoots.ComposeRoots[i] = "/opt/stack"
	}
	if err := ValidateAppConfig(tooManyRoots); err == nil {
		t.Fatal("expected ValidateAppConfig to reject excessive composeRoots")
	}
}

func TestDetectHostHardware(t *testing.T) {
	hw := DetectHostHardware()
	if hw.TotalRAMGB < 2 || hw.MaxWSLMemGB < 2 || hw.LogicalCPUs < 1 {
		t.Fatalf("unexpected hardware values: %+v", hw)
	}
}

func TestPortableConfigAndDefaultBackup(t *testing.T) {
	if !isPortableDirCandidate(`D:\WSL\light-docker-manager\dist`) {
		t.Fatal("expected D:\\WSL\\light-docker-manager\\dist to be portable-friendly")
	}
	if isPortableDirCandidate(`C:\Program Files\light-docker-manager`) || isPortableDirCandidate(os.TempDir()) {
		t.Fatal("system/temp directories must not be portable config candidates")
	}
	notADir := filepath.Join(t.TempDir(), "file.exe")
	if err := os.WriteFile(notADir, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if isPortableDirCandidate(notADir) {
		t.Fatal("non-directory path must not be a portable config candidate")
	}
	def := DefaultAppConfig(`D:\WSL\light-docker-manager\dist\config.json`)
	if !strings.EqualFold(def.BackupDir, `D:\WSL\light-docker-manager\backup`) {
		t.Fatalf("expected parent backup dir for dist/, got %q", def.BackupDir)
	}
}
