package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"light-docker-manager/internal/host"
	"light-docker-manager/internal/security"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxArchiveEntries    = 100000
	maxArchiveTotalBytes = 4 << 30 // 4 GiB uncompressed limit
	maxSingleEntryBytes  = 2 << 30 // 2 GiB single file limit
	maxCapturedLogBytes  = 64 * 1024
)

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	limit := c.max
	if limit <= 0 {
		limit = maxCapturedLogBytes
	}
	rem := limit - c.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			c.buf.Write(p[:rem])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	return c.buf.String()
}

// Entry represents a single backup archive file in BackupDir.
type Entry struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"` // image | volume | other
	SizeBytes int64  `json:"sizeBytes"`
	SizeHuman string `json:"sizeHuman"`
	ModTime   string `json:"modTime"`
}

// Summary lists all backup files and total disk usage in BackupDir.
type Summary struct {
	Dir       string  `json:"dir"`
	Entries   []Entry `json:"entries"`
	TotalSize string  `json:"totalSize"`
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func classifyArchiveKind(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasPrefix(lower, "image-"):
		return "image"
	case strings.HasPrefix(lower, "volume-"):
		return "volume"
	default:
		return "other"
	}
}

// List scans backupDir safely and returns non-symlink tar/tar.gz/tgz entries.
func List(backupDir string) (Summary, error) {
	if !security.IsValidBackupDir(backupDir) {
		return Summary{}, errors.New("备份目录路径无效")
	}
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return Summary{}, err
	}
	des, err := os.ReadDir(backupDir)
	if err != nil {
		return Summary{}, err
	}
	var entries []Entry
	var totalBytes int64
	for _, de := range des {
		if de.IsDir() || de.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := de.Name()
		if !security.IsValidArchiveName(name) {
			continue
		}
		fi, err := de.Info()
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		totalBytes += fi.Size()
		entries = append(entries, Entry{
			Name:      name,
			Kind:      classifyArchiveKind(name),
			SizeBytes: fi.Size(),
			SizeHuman: humanBytes(fi.Size()),
			ModTime:   fi.ModTime().Format("2006-01-02 15:04:05"),
		})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		return entries[i].ModTime > entries[j].ModTime
	})
	return Summary{
		Dir:       backupDir,
		Entries:   entries,
		TotalSize: humanBytes(totalBytes),
	}, nil
}

func safeArchiveSlug(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 64 {
		out = out[:64]
	}
	if out == "" {
		return "archive"
	}
	return out
}

func writeSSE(w http.ResponseWriter, flusher http.Flusher, event, data string) {
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, strings.ReplaceAll(data, "\n", " "))
	if flusher != nil {
		flusher.Flush()
	}
}

// StreamExportImage exports an image with `docker save` gzipped atomically to backupDir.
func StreamExportImage(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, dockerCtx, imageRef, backupDir string) {
	if !security.IsValidImageRef(imageRef) {
		writeSSE(w, flusher, "error", "镜像名称格式无效")
		return
	}
	if !security.IsValidBackupDir(backupDir) {
		writeSSE(w, flusher, "error", "备份目录无效")
		return
	}
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}

	filename := fmt.Sprintf("image-%s-%s.tar.gz", safeArchiveSlug(imageRef), time.Now().Format("20060102-150405"))
	destPath := filepath.Join(backupDir, filename)
	writeSSE(w, flusher, "log", "正在导出镜像 "+imageRef+" -> "+filename)

	tmp, err := os.CreateTemp(backupDir, ".exp-*")
	if err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	gz := gzip.NewWriter(tmp)
	cmd := host.NewDockerCmd(ctx, dockerCtx, "save", "--", imageRef)
	cmd.Stdout = gz
	errBuf := &cappedBuffer{max: maxCapturedLogBytes}
	cmd.Stderr = errBuf

	if err := cmd.Run(); err != nil {
		_ = gz.Close()
		_ = tmp.Close()
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		writeSSE(w, flusher, "error", msg)
		return
	}
	if err := gz.Close(); err != nil {
		_ = tmp.Close()
		writeSSE(w, flusher, "error", err.Error())
		return
	}
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}
	cleanup = false

	fi, _ := os.Stat(destPath)
	sizeStr := ""
	if fi != nil {
		sizeStr = humanBytes(fi.Size())
	}
	writeSSE(w, flusher, "log", fmt.Sprintf("镜像导出完成: %s (%s)", filename, sizeStr))
	writeSSE(w, flusher, "done", filename)
}

// StreamExportVolume exports a Docker volume safely via ephemeral Alpine container (`tar -czf -`) into backupDir.
func StreamExportVolume(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, dockerCtx, volumeName, backupDir string) {
	if !security.IsValidVolumeName(volumeName) {
		writeSSE(w, flusher, "error", "数据卷名称无效")
		return
	}
	if !security.IsValidBackupDir(backupDir) {
		writeSSE(w, flusher, "error", "备份目录无效")
		return
	}
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}

	filename := fmt.Sprintf("volume-%s-%s.tar.gz", safeArchiveSlug(volumeName), time.Now().Format("20060102-150405"))
	destPath := filepath.Join(backupDir, filename)
	writeSSE(w, flusher, "log", "正在通过临时容器打包数据卷 "+volumeName+" -> "+filename)

	tmp, err := os.CreateTemp(backupDir, ".volexp-*")
	if err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	cmd := host.NewDockerCmd(ctx, dockerCtx, "run", "--rm", "--network", "none", "--security-opt", "no-new-privileges", "-v", volumeName+":/source:ro", "alpine:latest", "tar", "-czf", "-", "-C", "/source", ".")
	cmd.Stdout = tmp
	errBuf := &cappedBuffer{max: maxCapturedLogBytes}
	cmd.Stderr = errBuf

	if err := cmd.Run(); err != nil {
		_ = tmp.Close()
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		writeSSE(w, flusher, "error", msg)
		return
	}
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}
	cleanup = false

	fi, _ := os.Stat(destPath)
	sizeStr := ""
	if fi != nil {
		sizeStr = humanBytes(fi.Size())
	}
	writeSSE(w, flusher, "log", fmt.Sprintf("数据卷导出完成: %s (%s)", filename, sizeStr))
	writeSSE(w, flusher, "done", filename)
}

func isGzipFilename(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz")
}

// StreamSanitizedTar validates tar headers and streams clean regular files and directories to w,
// rejecting symlinks, hardlinks, device nodes, FIFOs, path traversal, and oversized payloads.
func StreamSanitizedTar(r io.Reader, w io.Writer) (int64, error) {
	tr := tar.NewReader(r)
	tw := tar.NewWriter(w)
	var totalBytes int64
	entries := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return totalBytes, fmt.Errorf("归档读取失败: %w", err)
		}
		entries++
		if entries > maxArchiveEntries {
			return totalBytes, errors.New("归档包含过多条目，已拦截")
		}

		if strings.Contains(strings.ReplaceAll(hdr.Name, `\`, `/`), "..") {
			return totalBytes, fmt.Errorf("检测到危险路径跳转: %s", hdr.Name)
		}
		cleanName := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(hdr.Name, `\`, `/`)), "/")
		if cleanName == "" || cleanName == "." {
			if hdr.Typeflag == tar.TypeDir {
				continue
			}
			return totalBytes, errors.New("归档包含无效根条目")
		}

		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA, tar.TypeDir:
		case tar.TypeSymlink, tar.TypeLink:
			return totalBytes, fmt.Errorf("安全策略禁止归档中的链接文件: %s", hdr.Name)
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return totalBytes, fmt.Errorf("安全策略禁止归档中的设备或管道节点: %s", hdr.Name)
		default:
			if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader {
				continue
			}
			return totalBytes, fmt.Errorf("不支持的归档条目类型: %s", hdr.Name)
		}

		if hdr.Size < 0 || hdr.Size > maxSingleEntryBytes {
			return totalBytes, fmt.Errorf("单文件大小超限: %s", hdr.Name)
		}
		totalBytes += hdr.Size
		if totalBytes > maxArchiveTotalBytes {
			return totalBytes, errors.New("归档解压总大小超出安全上限")
		}

		cleanHdr := tar.Header{
			Typeflag: hdr.Typeflag,
			Name:     cleanName,
			Size:     hdr.Size,
			Mode:     hdr.Mode & 0777, // strip setuid/setgid/sticky bits
			ModTime:  hdr.ModTime,
		}
		if cleanHdr.Typeflag == tar.TypeRegA {
			cleanHdr.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(&cleanHdr); err != nil {
			return totalBytes, err
		}
		if hdr.Size > 0 {
			written, err := io.CopyN(tw, tr, hdr.Size)
			if err != nil {
				return totalBytes, err
			}
			if written != hdr.Size {
				return totalBytes, io.ErrUnexpectedEOF
			}
		}
	}
	if err := tw.Close(); err != nil {
		return totalBytes, err
	}
	return totalBytes, nil
}

// ValidateArchiveFile verifies an archive passes strict tar sanitization and trailing-data checks.
func ValidateArchiveFile(filePath string) error {
	f, err := openLockedArchive(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	br := bufio.NewReader(f)
	if isGzipFilename(filePath) {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("Gzip 头部无效: %w", err)
		}
		gz.Multistream(false)
		if _, err := StreamSanitizedTar(gz, io.Discard); err != nil {
			_ = gz.Close()
			return err
		}
		if err := gz.Close(); err != nil {
			return err
		}
		if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
			return errors.New("检测到多段拼接 Gzip 归档，已拒绝")
		}
		return nil
	}

	_, err = StreamSanitizedTar(br, io.Discard)
	return err
}

// StreamRestoreImage imports an image archive into Docker using `docker load`.
func StreamRestoreImage(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, dockerCtx, backupDir, archiveName string) {
	if !security.IsValidBackupDir(backupDir) || !security.IsValidArchiveName(archiveName) {
		writeSSE(w, flusher, "error", "备份路径或文件名无效")
		return
	}
	srcPath := filepath.Join(backupDir, archiveName)
	f, err := openLockedArchive(srcPath)
	if err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}
	defer f.Close()

	if fi, statErr := f.Stat(); statErr != nil || fi.Size() > maxArchiveTotalBytes {
		writeSSE(w, flusher, "error", "镜像归档文件大小超出安全上限")
		return
	}

	writeSSE(w, flusher, "log", "正在导入镜像归档 "+archiveName)
	cmd := host.NewDockerCmd(ctx, dockerCtx, "load")
	cmd.Stdin = f
	errBuf := &cappedBuffer{max: maxCapturedLogBytes}
	outBuf := &cappedBuffer{max: maxCapturedLogBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		writeSSE(w, flusher, "error", msg)
		return
	}
	host.InvalidateCaches()
	writeSSE(w, flusher, "log", strings.TrimSpace(outBuf.String()))
	writeSSE(w, flusher, "done", "ok")
}

// StreamRestoreVolume validates a backup archive and pipes sanitized tar entries into an ephemeral Alpine container mounted to targetVolume.
func StreamRestoreVolume(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, dockerCtx, backupDir, archiveName, targetVolume string) {
	if !security.IsValidBackupDir(backupDir) || !security.IsValidArchiveName(archiveName) || !security.IsValidVolumeName(targetVolume) {
		writeSSE(w, flusher, "error", "参数无效")
		return
	}
	srcPath := filepath.Join(backupDir, archiveName)
	writeSSE(w, flusher, "log", "正在安全校验归档 "+archiveName)
	if err := ValidateArchiveFile(srcPath); err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}

	if _, err := host.RunDocker(ctx, dockerCtx, 10*time.Second, "volume", "create", "--", targetVolume); err != nil {
		writeSSE(w, flusher, "error", "创建数据卷失败: "+err.Error())
		return
	}

	f, err := openLockedArchive(srcPath)
	if err != nil {
		writeSSE(w, flusher, "error", err.Error())
		return
	}
	defer f.Close()

	if fi, statErr := f.Stat(); statErr != nil || fi.Size() > maxArchiveTotalBytes {
		writeSSE(w, flusher, "error", "镜像归档文件大小超出安全上限")
		return
	}

	var tarInput io.Reader = f
	if isGzipFilename(srcPath) {
		gz, err := gzip.NewReader(f)
		if err != nil {
			writeSSE(w, flusher, "error", err.Error())
			return
		}
		defer gz.Close()
		gz.Multistream(false)
		tarInput = gz
	}

	pr, pw := io.Pipe()
	pipeErrCh := make(chan error, 1)
	go func() {
		_, err := StreamSanitizedTar(tarInput, pw)
		_ = pw.CloseWithError(err)
		pipeErrCh <- err
	}()

	writeSSE(w, flusher, "log", "正在向数据卷 "+targetVolume+" 恢复数据")
	cmd := host.NewDockerCmd(ctx, dockerCtx, "run", "--rm", "-i", "--network", "none", "--security-opt", "no-new-privileges", "-v", targetVolume+":/dest", "alpine:latest", "tar", "-xpf", "-", "--no-same-owner", "-C", "/dest")
	cmd.Stdin = pr
	errBuf := &cappedBuffer{max: maxCapturedLogBytes}
	cmd.Stderr = errBuf

	runErr := cmd.Run()
	_ = pr.Close()
	pipeErr := <-pipeErrCh
	if pipeErr != nil {
		writeSSE(w, flusher, "error", pipeErr.Error())
		return
	}
	if runErr != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = runErr.Error()
		}
		writeSSE(w, flusher, "error", msg)
		return
	}

	host.InvalidateCaches()
	writeSSE(w, flusher, "log", "数据卷恢复完成: "+targetVolume)
	writeSSE(w, flusher, "done", "ok")
}

// Delete removes an archive file from backupDir after validating filename and non-symlink status.
func Delete(backupDir, archiveName string) error {
	if !security.IsValidBackupDir(backupDir) || !security.IsValidArchiveName(archiveName) {
		return errors.New("备份路径或文件名无效")
	}
	target := filepath.Join(backupDir, archiveName)
	fi, err := os.Lstat(target)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return errors.New("拒绝删除符号链接或非常规文件")
	}
	return os.Remove(target)
}
