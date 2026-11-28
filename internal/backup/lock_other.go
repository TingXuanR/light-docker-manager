//go:build !darwin

package backup

import (
	"errors"
	"os"
)

func openLockedArchive(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("归档文件不能是符号链接或特殊文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi2, err := f.Stat()
	if err != nil || !fi2.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("归档文件必须是常规文件")
	}
	return f, nil
}
