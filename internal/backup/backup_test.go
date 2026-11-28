package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func buildTarBytes(t *testing.T, gzipped bool, entries []tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	var tw *tar.Writer
	var gw *gzip.Writer
	if gzipped {
		gw = gzip.NewWriter(&buf)
		tw = tar.NewWriter(gw)
	} else {
		tw = tar.NewWriter(&buf)
	}
	for _, h := range entries {
		hdr := h
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Size > 0 {
			if _, err := tw.Write(bytes.Repeat([]byte("a"), int(hdr.Size))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if gw != nil {
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestValidateTarReaderAndFile(t *testing.T) {
	safeArchive := buildTarBytes(t, true, []tar.Header{
		{Name: "./", Typeflag: tar.TypeDir, Mode: 0755},
		{Name: "./config/my settings.json", Typeflag: tar.TypeReg, Mode: 0644, Size: 12},
		{Name: "./v1/", Typeflag: tar.TypeDir, Mode: 0755},
		{Name: "./sub/", Typeflag: tar.TypeDir, Mode: 0755},
		{Name: "./sub/latest", Typeflag: tar.TypeSymlink, Mode: 0777, Linkname: "v1/data"},
		{Name: "./copy.json", Typeflag: tar.TypeLink, Mode: 0644, Linkname: "./config/my settings.json"},
	})
	tmpPath := filepath.Join(t.TempDir(), "safe.tar.gz")
	if err := os.WriteFile(tmpPath, safeArchive, 0644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchiveFile(context.Background(), tmpPath); err != nil {
		t.Fatalf("expected safe tar.gz archive to pass, got: %v", err)
	}

	unsafeCases := []struct {
		name    string
		entries []tar.Header
	}{
		{"spoofed symlink name with arrow", []tar.Header{
			{Name: "./foo -> bar", Typeflag: tar.TypeSymlink, Linkname: "/etc/cron.d/pwn"},
		}},
		{"absolute path", []tar.Header{
			{Name: "/etc/cron.d/pwn", Typeflag: tar.TypeReg, Size: 1},
		}},
		{"parent traversal", []tar.Header{
			{Name: "../../etc/passwd", Typeflag: tar.TypeReg, Size: 1},
		}},
		{"nested traversal", []tar.Header{
			{Name: "./a/../../etc/passwd", Typeflag: tar.TypeReg, Size: 1},
		}},
		{"absolute symlink", []tar.Header{
			{Name: "./x", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		}},
		{"relative parent symlink", []tar.Header{
			{Name: "./sub/latest", Typeflag: tar.TypeSymlink, Linkname: "../v1"},
		}},
		{"multi-hop symlink chain", []tar.Header{
			{Name: "./d/", Typeflag: tar.TypeDir},
			{Name: "./d/l", Typeflag: tar.TypeSymlink, Linkname: "inner"},
			{Name: "./d/l/payload", Typeflag: tar.TypeSymlink, Linkname: "target"},
		}},
		{"write through symlink", []tar.Header{
			{Name: "./dir", Typeflag: tar.TypeSymlink, Linkname: "target"},
			{Name: "./dir/pwn", Typeflag: tar.TypeReg, Size: 5},
		}},
		{"escaping hardlink", []tar.Header{
			{Name: "./x", Typeflag: tar.TypeLink, Linkname: "/etc/shadow"},
		}},
		{"device node", []tar.Header{
			{Name: "./dev/null", Typeflag: tar.TypeChar},
		}},
		{"fifo node", []tar.Header{
			{Name: "./pipe", Typeflag: tar.TypeFifo},
		}},
	}

	for _, tc := range unsafeCases {
		raw := buildTarBytes(t, false, tc.entries)
		if err := ValidateTarReader(context.Background(), tar.NewReader(bytes.NewReader(raw))); err == nil {
			t.Fatalf("expected %s to fail tar validation", tc.name)
		}
	}

	// Trailing decompression stream bomb guard (via limitedStatReader).
	var bombBuf bytes.Buffer
	gw := gzip.NewWriter(&bombBuf)
	_, _ = gw.Write(bytes.Repeat([]byte{0}, 4096))
	_ = gw.Close()
	gzr, err := gzip.NewReader(&bombBuf)
	if err != nil {
		t.Fatal(err)
	}
	defer gzr.Close()
	lsr := &limitedStatReader{r: gzr, max: 1024}
	buf := make([]byte, 2048)
	_, readErr := lsr.Read(buf)
	if readErr == nil {
		_, readErr = lsr.Read(buf)
	}
	if readErr == nil {
		t.Fatal("expected limitedStatReader to reject oversized decompressed stream")
	}
}

func TestValidateArchiveReaderRejectsTrailingGzipBombAndCorruptTrailer(t *testing.T) {
	baseArchive := buildTarBytes(t, true, []tar.Header{
		{Name: "./ok.txt", Typeflag: tar.TypeReg, Mode: 0644, Size: 4},
	})

	// Concatenated second gzip stream larger than maxTrailingArchiveBytes must be rejected.
	var trailingBomb bytes.Buffer
	trailingBomb.Write(baseArchive)
	gw := gzip.NewWriter(&trailingBomb)
	chunk := make([]byte, 1024*1024)
	for i := 0; i < 17; i++ {
		if _, err := gw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchiveReader(context.Background(), bytes.NewReader(trailingBomb.Bytes()), true); err == nil {
		t.Fatal("expected ValidateArchiveReader to reject oversized trailing gzip stream")
	}

	// Corrupt gzip CRC/ISIZE trailer must also be detected after draining.
	corrupt := append([]byte(nil), baseArchive...)
	corrupt[len(corrupt)-1] ^= 0xff
	if err := ValidateArchiveReader(context.Background(), bytes.NewReader(corrupt), true); err == nil {
		t.Fatal("expected ValidateArchiveReader to reject corrupt gzip trailer")
	}
}

func TestListFiltersNonArchivesAndPartFiles(t *testing.T) {
	dir := t.TempDir()
	imgDir := filepath.Join(dir, "images")
	if err := os.MkdirAll(imgDir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ok.tar", "ok2.tar.gz", "desktop.ini", "partial.tar.part", ".hidden.tar"} {
		if err := os.WriteFile(filepath.Join(imgDir, name), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	sum := List(dir)
	if len(sum.Images) != 2 || sum.Images[0].Name != "ok.tar" || sum.Images[1].Name != "ok2.tar.gz" {
		t.Fatalf("expected only valid archive files, got %+v", sum.Images)
	}
}

func TestStreamSanitizedTarStripsSetuidAndXattrsAndRejectsUnsafe(t *testing.T) {
	// Archive with setuid+setgid mode and security capability xattr.
	raw := buildTarBytes(t, true, []tar.Header{
		{Name: "./", Typeflag: tar.TypeDir, Mode: 0755},
		{
			Name:       "./bin/app",
			Typeflag:   tar.TypeReg,
			Mode:       06755,
			Size:       5,
			PAXRecords: map[string]string{"SCHILY.xattr.security.capability": "AAAA"},
		},
	})
	var sanitized bytes.Buffer
	if err := StreamSanitizedTar(context.Background(), bytes.NewReader(raw), true, &sanitized); err != nil {
		t.Fatalf("expected sanitized tar stream to succeed, got: %v", err)
	}

	tr := tar.NewReader(&sanitized)
	hdr, err := tr.Next()
	if err != nil {
		t.Fatalf("failed reading sanitized tar header: %v", err)
	}
	if hdr.Name != "bin/app" {
		t.Fatalf("expected canonical name bin/app, got %q", hdr.Name)
	}
	if hdr.Mode&06000 != 0 || hdr.Mode != 0755 {
		t.Fatalf("expected setuid/setgid stripped (mode 0755), got %#o", hdr.Mode)
	}
	if len(hdr.PAXRecords) != 0 {
		t.Fatalf("expected PAX xattrs stripped, got %+v", hdr.PAXRecords)
	}

	bad := buildTarBytes(t, false, []tar.Header{
		{Name: "../../etc/passwd", Typeflag: tar.TypeReg, Mode: 0644, Size: 2},
	})
	var sink bytes.Buffer
	if err := StreamSanitizedTar(context.Background(), bytes.NewReader(bad), false, &sink); err == nil {
		t.Fatal("expected traversal archive to fail StreamSanitizedTar")
	}
}
