// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history

import (
	"strings"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
)

// CompareEdges — 통신 기록의 순서. 안정 필드(관측 수와 시각을 뺀 열한 개)를 정해진 순서로 **하나씩** 비교한다.
// 문자열은 바이트 순, 포트는 수, 열거형은 이름의 바이트 순이다. 모든 필드가 같을 때만 0이다.
//
// v0.28.0까지는 필드를 `|`로 이은 문자열로 비교했다. 값에 `|`가 들면 경계가 옮겨져 서로 다른 기록이 같은
// 문자열이 될 수 있었다. 이 비교는 필드 경계를 지킨다. 옛 순서와 다른 경우는 두 값 가운데 하나가 다른 하나의
// 앞부분일 때뿐이다(포트 443과 4433 등).
//
// 정규화의 기록 정렬, `-diff`의 줄 순서, v2 지문이 이것을 쓴다. v1 지문은 쓰지 않는다(v1은 닫혀 있다).
func CompareEdges(a, b *discoveryv1.ObservedEdge) int {
	for _, c := range []int{
		strings.Compare(a.GetSrcNodeId(), b.GetSrcNodeId()),
		strings.Compare(a.GetDstNodeId(), b.GetDstNodeId()),
		strings.Compare(a.GetDstAddr(), b.GetDstAddr()),
		cmpU32(a.GetPort(), b.GetPort()),
		strings.Compare(a.GetProtocol().String(), b.GetProtocol().String()),
		strings.Compare(a.GetRole().String(), b.GetRole().String()),
		strings.Compare(a.GetDetectionMethod().String(), b.GetDetectionMethod().String()),
		strings.Compare(a.GetNegotiatedGroup(), b.GetNegotiatedGroup()),
		strings.Compare(a.GetCipher(), b.GetCipher()),
		strings.Compare(a.GetAppKey(), b.GetAppKey()),
		strings.Compare(a.GetAppKeyKind(), b.GetAppKeyKind()),
	} {
		if c != 0 {
			return c
		}
	}
	return 0
}

func cmpU32(a, b uint32) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
