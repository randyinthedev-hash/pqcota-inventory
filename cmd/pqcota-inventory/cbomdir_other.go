// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

// Linux 밖에서는 -out-dir을 받지 않는다(인자 검사에서 종료 2). 아래는 컴파일을 위한 자리다.
const outDirSupported = false

func renameNoReplaceOS(oldpath, newpath string) error { return errNoReplaceNotOnHere }

func syncDirOS(dir string) error { return errNoReplaceNotOnHere }
