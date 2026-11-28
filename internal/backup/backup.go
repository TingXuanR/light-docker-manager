package backup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"light-docker-manager/internal/docker"
	"light-docker-manager/internal/security"
	"light-docker-manager/internal/wsl"
)

type Entry struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	SizeB   int64  `json:"sizeBytes"`
	Size    string `json:"size"`
	ModTime string `json:"modTime"`
}

type Summary struct {
	Root     string   `json:"root"`
	Images   []Entry  `json:"images"`
	Volumes  []Entry  `json:"volumes"`
	Configs  []string `json:"configs"`
	HostData []string `json:"hostData"`
}

func humanBytes(b int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.2f GB", float64(b)/gb)
	case b >= mb:
		return fmt.Sprintf("%.1f MB", float64(b)/mb)
	case b >= kb:
		return fmt.Sprintf("%.1f KB", float64(b)/kb)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func scanDir(dir, kind string) []Entry {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Entry
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 || strings.HasSuffix(strings.ToLower(name), ".part") || !security.IsValidBackupFile(name) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, Entry{
			Name:    name,
			Kind:    kind,
			SizeB:   info.Size(),
			Size:    humanBytes(info.Size()),
			ModTime: info.ModTime().Format("2006-01-02 15:04"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func List(backupDir string) Summary {
	sum := Summary{
		Root:    backupDir,
		Images:  scanDir(filepath.Join(backupDir, "images"), "images"),
		Volumes: scanDir(filepath.Join(backupDir, "volumes"), "volumes"),
	}
	if entries, err := os.ReadDir(filepath.Join(backupDir, "configs")); err == nil {
		for _, e := range entries {
			sum.Configs = append(sum.Configs, e.Name())
		}
	}
	if entries, err := os.ReadDir(filepath.Join(backupDir, "host-data")); err == nil {
		for _, e := range entries {
			sum.HostData = append(sum.HostData, e.Name())
		}
	}
	return sum
}

func sanitizeArchiveName(s string) string {
	r := strings.NewReplacer("/", "_", ":", "_", "@", "_", " ", "_")
	cleaned := r.Replace(s)
	var b strings.Builder
	for _, ch := range cleaned {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			b.WriteRune(ch)
		}
	}
	res := strings.Trim(b.String(), "._-")
	if res == "" {
		return "backup"
	}
	return res
}

func StreamExportImage(w http.ResponseWriter, r *http.Request, distro, backupDir, imageRef string) {
	if !security.IsValidDistroName(distro) || !security.IsValidImageRef(imageRef) {
		security.WriteError(w, http.StatusBadRequest, "invalid distro or image reference")
		return
	}
	imgDir := filepath.Join(backupDir, "images")
	if err := os.MkdirAll(imgDir, 0755); err != nil {
		security.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	file := sanitizeArchiveName(imageRef) + ".tar"
	winDst := filepath.Join(imgDir, file)
	tmpWinDst := winDst + ".part"
	_ = os.Remove(tmpWinDst)
	wslTmpDst, err := wsl.ResolveWSLPath(r.Context(), distro, tmpWinDst)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	intro := fmt.Sprintf("正在导出镜像 %s -> %s（大型镜像可能需要数十秒，请稍候）...", imageRef, file)
	finalize := func(ok bool) (string, bool) {
		if !ok {
			_ = os.Remove(tmpWinDst)
			return "", false
		}
		if err := os.Rename(tmpWinDst, winDst); err != nil {
			_ = os.Remove(winDst)
			if err2 := os.Rename(tmpWinDst, winDst); err2 != nil {
				_ = os.Remove(tmpWinDst)
				return "保存归档失败: " + err2.Error(), false
			}
		}
		if st, err := os.Stat(winDst); err == nil {
			return fmt.Sprintf("导出完成：%s (%s)", file, humanBytes(st.Size())), true
		}
		return "导出完成：" + file, true
	}
	docker.StreamCommandSSEWithFinalize(w, r, intro, finalize, "wsl.exe", "-d", distro, "--exec", "docker", "save", "-o", wslTmpDst, imageRef)
}

func StreamExportVolume(w http.ResponseWriter, r *http.Request, distro, backupDir, volumeName string) {
	if !security.IsValidDistroName(distro) || !security.IsValidVolumeName(volumeName) {
		security.WriteError(w, http.StatusBadRequest, "invalid distro or volume name")
		return
	}
	volDir := filepath.Join(backupDir, "volumes")
	if err := os.MkdirAll(volDir, 0755); err != nil {
		security.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	mp, err := docker.InspectSafeVolumeMountpoint(r.Context(), distro, volumeName)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	file := sanitizeArchiveName(volumeName) + ".tar.gz"
	winDst := filepath.Join(volDir, file)
	tmpWinDst := winDst + ".part"
	_ = os.Remove(tmpWinDst)
	wslTmpDst, err := wsl.ResolveWSLPath(r.Context(), distro, tmpWinDst)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	intro := fmt.Sprintf("正在压缩打包数据卷 %s -> %s ...", volumeName, file)
	finalize := func(ok bool) (string, bool) {
		if !ok {
			_ = os.Remove(tmpWinDst)
			return "", false
		}
		if err := os.Rename(tmpWinDst, winDst); err != nil {
			_ = os.Remove(winDst)
			if err2 := os.Rename(tmpWinDst, winDst); err2 != nil {
				_ = os.Remove(tmpWinDst)
				return "保存归档失败: " + err2.Error(), false
			}
		}
		if st, err := os.Stat(winDst); err == nil {
			return fmt.Sprintf("打包完成：%s (%s)", file, humanBytes(st.Size())), true
		}
		return "打包完成：" + file, true
	}
	docker.StreamCommandSSEWithFinalize(w, r, intro, finalize, "wsl.exe", "-d", distro, "-u", "root", "--exec", "tar", "--one-file-system", "-czf", wslTmpDst, "-C", mp, ".")
}

func ensureRegularArchiveFile(winPath string) error {
	fi, err := os.Lstat(winPath)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return errors.New("拒绝操作符号链接或非常规归档文件")
	}
	return nil
}

func openLockedArchive(winPath string) (*os.File, error) {
	if err := ensureRegularArchiveFile(winPath); err != nil {
		return nil, err
	}
	p, err := syscall.UTF16PtrFromString(winPath)
	if err != nil {
		return nil, err
	}
	// Share read-only: Windows kernel prevents external writers/renames/deletions while handle is held open.
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), winPath), nil
}

func StreamRestoreImage(w http.ResponseWriter, r *http.Request, distro, backupDir, filename string) {
	if !security.IsValidDistroName(distro) || !security.IsValidBackupFile(filename) {
		security.WriteError(w, http.StatusBadRequest, "invalid image backup file")
		return
	}
	winPath := filepath.Join(backupDir, "images", filename)
	f, err := openLockedArchive(winPath)
	if err != nil {
		if os.IsNotExist(err) {
			security.WriteError(w, http.StatusNotFound, "backup file not found")
			return
		}
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer f.Close()

	intro := fmt.Sprintf("正在导入镜像包 %s ...", filename)
	finalize := func(ok bool) (string, bool) {
		if ok {
			docker.InvalidateDockerCaches(distro)
		}
		return "", ok
	}
	docker.StreamCommandSSEWithStdin(w, r, f, intro, finalize, "wsl.exe", "-d", distro, "--exec", "docker", "load")
}

func cleanRelTarPath(p string) string {
	c := path.Clean(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	return strings.TrimPrefix(c, "./")
}

func isSafeRelTarPath(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" || strings.ContainsAny(p, "\x00\r\n") || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
		return false
	}
	for _, seg := range strings.Split(strings.ReplaceAll(p, `\`, "/"), "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

func traversesSymlink(entry string, symlinks map[string]bool) bool {
	c := cleanRelTarPath(entry)
	if c == "" || c == "." {
		return false
	}
	parts := strings.Split(c, "/")
	prefix := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if prefix == "" {
			prefix = part
		} else {
			prefix += "/" + part
		}
		if symlinks[prefix] {
			return true
		}
	}
	return false
}

const (
	maxTarEntries           = 500_000
	maxTarBytes             = int64(128) * 1024 * 1024 * 1024
	maxTrailingArchiveBytes = int64(16) * 1024 * 1024
)

type limitedStatReader struct {
	r   io.Reader
	n   int64
	max int64
}

func (l *limitedStatReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.max {
		return n, errors.New("归档解压流大小超过安全上限")
	}
	return n, err
}

func ValidateArchiveReader(ctx context.Context, r io.Reader, isGzip bool) error {
	return StreamSanitizedTar(ctx, r, isGzip, nil)
}

// StreamSanitizedTar validates tar headers in a single streaming pass and, when w != nil,
// writes a canonical PAX tar stream with setuid/setgid bits and xattrs stripped before draining
// trailing compressed bytes to verify Gzip CRC trailers and block concatenated Gzip bombs.
func StreamSanitizedTar(ctx context.Context, r io.Reader, isGzip bool, w io.Writer) error {
	br := bufio.NewReaderSize(r, 256*1024)
	var src io.Reader = br
	if isGzip {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer gz.Close()
		src = &limitedStatReader{r: gz, max: maxTarBytes}
	}
	var tw *tar.Writer
	if w != nil {
		tw = tar.NewWriter(w)
	}
	if err := sanitizeAndValidateTar(ctx, tar.NewReader(src), tw); err != nil {
		if tw != nil {
			_ = tw.Close()
		}
		return err
	}
	if tw != nil {
		if err := tw.Close(); err != nil {
			return err
		}
	}
	// Drain trailing bytes so gzip CRC32/ISIZE trailers are verified and concatenated gzip bombs are caught.
	trailing, err := io.Copy(io.Discard, io.LimitReader(src, maxTrailingArchiveBytes+1))
	if err != nil {
		return err
	}
	if trailing > maxTrailingArchiveBytes {
		return errors.New("归档末尾包含超长附加数据")
	}
	return nil
}

// ValidateArchiveFile validates a `.tar` or `.tar.gz` archive on Windows using Go's native
// binary archive/tar parser (immune to text-format spoofing and WSL 9P timeout limits).
func ValidateArchiveFile(ctx context.Context, winPath string) error {
	f, err := openLockedArchive(winPath)
	if err != nil {
		return err
	}
	defer f.Close()
	return ValidateArchiveReader(ctx, f, strings.HasSuffix(strings.ToLower(winPath), ".gz"))
}

// ValidateTarReader inspects binary tar headers before root extraction to prevent
// Tar Slip (absolute/.. paths), special files, and single/multi-hop symlink escapes.
func ValidateTarReader(ctx context.Context, tr *tar.Reader) error {
	return sanitizeAndValidateTar(ctx, tr, nil)
}

func sanitizeAndValidateTar(ctx context.Context, tr *tar.Reader, tw *tar.Writer) error {
	symlinks := map[string]bool{}
	var entries int
	var totalBytes int64

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeGNULongName || hdr.Typeflag == tar.TypeGNULongLink {
			continue
		}

		entries++
		if entries > maxTarEntries {
			return errors.New("归档条目数过多")
		}
		if hdr.Size < 0 || hdr.Size > maxTarBytes || totalBytes > maxTarBytes-hdr.Size {
			return errors.New("归档总解压体积超过安全上限")
		}
		totalBytes += hdr.Size

		var outHdr tar.Header
		emit := false
		if tw != nil {
			outHdr = tar.Header{
				Format:  tar.FormatPAX,
				Mode:    hdr.Mode & 01777, // Strip setuid (04000), setgid (02000), and type bits.
				Uid:     hdr.Uid,
				Gid:     hdr.Gid,
				Uname:   hdr.Uname,
				Gname:   hdr.Gname,
				ModTime: hdr.ModTime,
			}
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if hdr.Size != 0 {
				return fmt.Errorf("归档目录条目包含异常数据: %s", hdr.Name)
			}
			clean := cleanRelTarPath(hdr.Name)
			if clean == "" || clean == "." {
				continue
			}
			if !isSafeRelTarPath(hdr.Name) || traversesSymlink(hdr.Name, symlinks) {
				return fmt.Errorf("归档目录路径不安全: %s", hdr.Name)
			}
			if tw != nil {
				outHdr.Typeflag = tar.TypeDir
				outHdr.Name = clean + "/"
				emit = true
			}
		case tar.TypeReg, tar.TypeRegA:
			if !isSafeRelTarPath(hdr.Name) || traversesSymlink(hdr.Name, symlinks) {
				return fmt.Errorf("归档包含越界路径或经由符号链接写入: %s", hdr.Name)
			}
			if tw != nil {
				outHdr.Typeflag = tar.TypeReg
				outHdr.Name = cleanRelTarPath(hdr.Name)
				outHdr.Size = hdr.Size
				emit = true
			}
		case tar.TypeSymlink:
			if hdr.Size != 0 {
				return fmt.Errorf("符号链接条目包含异常数据: %s", hdr.Name)
			}
			cleanEntry := cleanRelTarPath(hdr.Name)
			if cleanEntry == "" || cleanEntry == "." || !isSafeRelTarPath(hdr.Name) || !isSafeRelTarPath(hdr.Linkname) {
				return fmt.Errorf("不安全的符号链接（禁止绝对路径或 .. 上级引用）: %s -> %s", hdr.Name, hdr.Linkname)
			}
			if traversesSymlink(hdr.Name, symlinks) {
				return fmt.Errorf("符号链接禁止经由已有符号链接创建: %s", hdr.Name)
			}
			symlinks[cleanEntry] = true
			if tw != nil {
				outHdr.Typeflag = tar.TypeSymlink
				outHdr.Name = cleanEntry
				outHdr.Linkname = strings.ReplaceAll(strings.TrimSpace(hdr.Linkname), `\`, "/")
				emit = true
			}
		case tar.TypeLink:
			if hdr.Size != 0 {
				return fmt.Errorf("硬链接条目包含异常数据: %s", hdr.Name)
			}
			if !isSafeRelTarPath(hdr.Name) || !isSafeRelTarPath(hdr.Linkname) ||
				traversesSymlink(hdr.Name, symlinks) || traversesSymlink(hdr.Linkname, symlinks) {
				return fmt.Errorf("不安全的硬链接目标: %s -> %s", hdr.Name, hdr.Linkname)
			}
			if tw != nil {
				outHdr.Typeflag = tar.TypeLink
				outHdr.Name = cleanRelTarPath(hdr.Name)
				outHdr.Linkname = cleanRelTarPath(hdr.Linkname)
				emit = true
			}
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return fmt.Errorf("归档包含不允许的设备节点或管道文件: %s", hdr.Name)
		default:
			return fmt.Errorf("归档包含不支持的条目类型 (%q): %s", hdr.Typeflag, hdr.Name)
		}

		if emit && tw != nil {
			if err := tw.WriteHeader(&outHdr); err != nil {
				return err
			}
			if (outHdr.Typeflag == tar.TypeReg) && hdr.Size > 0 {
				if _, err := io.CopyN(tw, tr, hdr.Size); err != nil {
					return err
				}
			}
		}
	}
}

func StreamRestoreVolume(w http.ResponseWriter, r *http.Request, distro, backupDir, filename, targetVolume string) {
	if !security.IsValidDistroName(distro) || !security.IsValidBackupFile(filename) {
		security.WriteError(w, http.StatusBadRequest, "invalid volume backup file")
		return
	}
	if targetVolume == "" {
		targetVolume = strings.TrimSuffix(strings.TrimSuffix(filename, ".tar.gz"), ".tar")
	}
	if !security.IsValidVolumeName(targetVolume) {
		security.WriteError(w, http.StatusBadRequest, "invalid target volume name")
		return
	}
	winPath := filepath.Join(backupDir, "volumes", filename)
	f, err := openLockedArchive(winPath)
	if err != nil {
		if os.IsNotExist(err) {
			security.WriteError(w, http.StatusNotFound, "backup file not found")
			return
		}
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Perform cheap Docker checks before streaming/validating archive bytes.
	using, err := docker.ActiveContainersUsingVolume(r.Context(), distro, targetVolume)
	if err != nil {
		_ = f.Close()
		security.WriteError(w, http.StatusInternalServerError, "无法检查数据卷占用状态: "+err.Error())
		return
	}
	if len(using) > 0 {
		_ = f.Close()
		security.WriteError(w, http.StatusConflict, fmt.Sprintf("数据卷 %q 正被运行中的容器 (%s) 挂载使用，请先停止相关容器后再恢复", targetVolume, strings.Join(using, ", ")))
		return
	}

	if _, err := wsl.RunDistro(r.Context(), distro, 8*time.Second, "docker", "volume", "create", targetVolume); err != nil {
		_ = f.Close()
		security.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	mp, err := docker.InspectSafeVolumeMountpoint(r.Context(), distro, targetVolume)
	if err != nil {
		_ = f.Close()
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	volRoot := path.Dir(mp)
	stageDir := volRoot + "/_restore_staging"
	oldDir := volRoot + "/_restore_old"
	if _, err := wsl.RunDistroRoot(r.Context(), distro, 30*time.Second, "sh", "-c", `rm -rf -- "$1" "$2" && mkdir -m 0755 -- "$1"`, "sh", stageDir, oldDir); err != nil {
		_ = f.Close()
		security.WriteError(w, http.StatusInternalServerError, "准备临时恢复目录失败: "+err.Error())
		return
	}

	isGz := strings.HasSuffix(strings.ToLower(filename), ".gz")
	sanitizedPR, sanitizedPW := io.Pipe()
	sanErrCh := make(chan error, 1)
	go func() {
		defer f.Close()
		sanErr := StreamSanitizedTar(r.Context(), f, isGz, sanitizedPW)
		_ = sanitizedPW.CloseWithError(sanErr)
		sanErrCh <- sanErr
	}()

	intro := fmt.Sprintf("正在安全校验并原子恢复 %s -> 数据卷 %s ...", filename, targetVolume)
	finalize := func(ok bool) (string, bool) {
		_ = sanitizedPR.Close()
		var sanErr error
		select {
		case sanErr = <-sanErrCh:
		default:
		}
		if !ok || sanErr != nil {
			_, _ = wsl.RunDistroRoot(context.Background(), distro, 30*time.Second, "rm", "-rf", "--", stageDir)
			if sanErr != nil {
				return "归档安全校验未通过: " + sanErr.Error(), false
			}
			return "", false
		}

		const swapScript = `set -e; mp="$1"; stage="$2"; old="$3"; rm -rf -- "$old"; mv -- "$mp" "$old"; if mv -- "$stage" "$mp"; then rm -rf -- "$old"; else mv -- "$old" "$mp" 2>/dev/null || true; exit 1; fi`
		if _, err := wsl.RunDistroRoot(context.Background(), distro, 120*time.Second, "sh", "-c", swapScript, "sh", mp, stageDir, oldDir); err != nil {
			_, _ = wsl.RunDistroRoot(context.Background(), distro, 30*time.Second, "rm", "-rf", "--", stageDir)
			return "原子切换恢复目录失败（原数据已保留）: " + err.Error(), false
		}
		docker.InvalidateDockerCaches(distro)
		return fmt.Sprintf("已原子恢复至数据卷 %s", targetVolume), true
	}

	// Stream the single-pass Go-sanitized canonical PAX tar stream to GNU tar into the staging dir.
	docker.StreamCommandSSEWithStdin(w, r, sanitizedPR, intro, finalize, "wsl.exe", "-d", distro, "-u", "root", "--exec", "tar", "--no-same-permissions", "-xf", "-", "-C", stageDir)
}

func Delete(backupDir, kind, filename string) error {
	if kind != "images" && kind != "volumes" {
		return errors.New("only images or volumes backups can be deleted here")
	}
	if !security.IsValidBackupFile(filename) {
		return errors.New("invalid backup filename")
	}
	full := filepath.Join(backupDir, kind, filename)
	if err := ensureRegularArchiveFile(full); err != nil {
		return err
	}
	return os.Remove(full)
}
