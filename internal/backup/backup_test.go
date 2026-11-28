package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func buildTarBytes(t *testing.T, fn func(tw *tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	fn(tw)
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close failed: %v", err)
	}
	return buf.Bytes()
}

func TestStreamSanitizedTarAllowsRegularAndStripsSetuid(t *testing.T) {
	raw := buildTarBytes(t, func(tw *tar.Writer) {
		content := []byte("hello mac docker")
		if err := tw.WriteHeader(&tar.Header{
			Name:     "sub/file.txt",
			Mode:     04755,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	})

	var sanitized bytes.Buffer
	if _, err := StreamSanitizedTar(bytes.NewReader(raw), &sanitized); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	tr := tar.NewReader(&sanitized)
	hdr, err := tr.Next()
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Name != "sub/file.txt" {
		t.Fatalf("unexpected cleaned name: %s", hdr.Name)
	}
	if hdr.Mode != 0755 {
		t.Fatalf("expected setuid bit stripped to 0755, got %o", hdr.Mode)
	}
}

func TestStreamSanitizedTarRejectsSymlinkAndTraversal(t *testing.T) {
	symRaw := buildTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{
			Name:     "evil-link",
			Linkname: "/etc/passwd",
			Typeflag: tar.TypeSymlink,
		})
	})
	if _, err := StreamSanitizedTar(bytes.NewReader(symRaw), &bytes.Buffer{}); err == nil {
		t.Fatal("expected symlink in tar to be rejected")
	}

	travRaw := buildTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{
			Name:     "../../outside.txt",
			Mode:     0644,
			Size:     0,
			Typeflag: tar.TypeReg,
		})
	})
	// Note path.Clean("/../../outside.txt") cleans to "outside.txt" unless raw had "..",
	// test explicit raw check on ValidateArchiveFile with gz.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(travRaw)
	_ = gw.Close()
	tmp := filepath.Join(t.TempDir(), "volume-test.tar.gz")
	if err := os.WriteFile(tmp, gzBuf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchiveFile(tmp); err == nil {
		t.Fatal("expected archive containing .. traversal segment to be rejected")
	}
}

func TestListFiltersInvalidNames(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "image-nginx-20260101-120000.tar.gz"), []byte("1234"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0600)

	sum, err := List(dir)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(sum.Entries) != 1 || sum.Entries[0].Kind != "image" {
		t.Fatalf("unexpected List summary: %+v", sum)
	}
}

func TestValidateArchiveRejectsMultistreamGzip(t *testing.T) {
	tar1 := buildTarBytes(t, func(tw *tar.Writer) {
		body := []byte("part1")
		_ = tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	})
	tar2 := buildTarBytes(t, func(tw *tar.Writer) {
		body := []byte("part2")
		_ = tw.WriteHeader(&tar.Header{Name: "b.txt", Mode: 0644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	})

	var multi bytes.Buffer
	for _, chunk := range [][]byte{tar1, tar2} {
		gw := gzip.NewWriter(&multi)
		_, _ = gw.Write(chunk)
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
	}

	tmp := filepath.Join(t.TempDir(), "volume-multi.tar.gz")
	if err := os.WriteFile(tmp, multi.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchiveFile(tmp); err == nil {
		t.Fatal("expected concatenated multistream gzip archive to be rejected")
	}
}

func TestStreamSanitizedTarStripsPAXAndXattrs(t *testing.T) {
	raw := buildTarBytes(t, func(tw *tar.Writer) {
		body := []byte("clean payload")
		err := tw.WriteHeader(&tar.Header{
			Name:     "dir/file.txt",
			Mode:     0644,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
			Format:   tar.FormatPAX,
			PAXRecords: map[string]string{
				"SCHILY.xattr.security.capability": "cap_net_raw=ep",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	})

	var clean bytes.Buffer
	if _, err := StreamSanitizedTar(bytes.NewReader(raw), &clean); err != nil {
		t.Fatalf("StreamSanitizedTar failed: %v", err)
	}
	tr := tar.NewReader(&clean)
	outHdr, err := tr.Next()
	if err != nil {
		t.Fatal(err)
	}
	if len(outHdr.PAXRecords) != 0 || len(outHdr.Xattrs) != 0 {
		t.Fatalf("expected PAXRecords and Xattrs stripped, got PAX=%+v Xattrs=%+v", outHdr.PAXRecords, outHdr.Xattrs)
	}
	if outHdr.Name != "dir/file.txt" {
		t.Fatalf("unexpected header name: %q", outHdr.Name)
	}
}
