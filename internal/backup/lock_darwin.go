//go:build darwin

package backup

import (
	"errors"
	"os"
	"syscall"
)

func openLockedArchive(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("无法打开归档文件（禁止符号链接或特殊文件）")
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("归档文件必须是常规文件")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("归档文件正在被其他进程占用")
	}
	return f, nil
}
