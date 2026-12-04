// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history

// SetObservationTestHooks — 시험 전용. 관측 기록 경로에서 노드 잠금을 건너뛰고(skipLock), 기존 관측을 찾아본 뒤
// 쓰기 시작하기 직전에 before를 부른다.
func SetObservationTestHooks(p *PgStore, skipLock bool, before func()) {
	p.testSkipLock = skipLock
	p.testBeforeObserve = before
}
