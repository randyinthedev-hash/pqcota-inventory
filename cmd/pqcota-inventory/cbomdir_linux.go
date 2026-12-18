// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Linux에는 대상이 있으면 실패하는 rename(renameat2 RENAME_NOREPLACE)이 있다.
const outDirSupported = true

// renameNoReplaceOS — 보통 rename(2)은 빈 디렉터리를 바꿔치운다. 이것은 대상이 있으면 EEXIST로 실패한다.
// 파일 시스템이 지원하지 않으면(EINVAL·ENOSYS·EOPNOTSUPP) 물러서지 않고 실패한다.
func renameNoReplaceOS(oldpath, newpath string) error {
	err := unix.Renameat2(unix.AT_FDCWD, oldpath, unix.AT_FDCWD, newpath, unix.RENAME_NOREPLACE)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EEXIST):
		return errOutExists
	case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EOPNOTSUPP):
		return errNoReplaceNotOnHere
	}
	return err
}

func syncDirOS(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
