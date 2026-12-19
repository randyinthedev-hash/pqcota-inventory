// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"strings"
	"testing"

	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/scope"
)

func policyOf(t *testing.T, csv string) *scope.AssetPolicy {
	t.Helper()
	p, err := scope.LoadAssetPolicy(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// pqcota#10: 노드 조건이 없는 정책의 처리 조건 지문은 v0.26.1과 같다(고정값은 v0.26.1의 식으로 계산한 것).
// 다섯 칸 파일이든 node 칸이 빈 여섯 칸 파일이든 같다.
func TestProcessingKeyUnchangedWithoutNodeRules(t *testing.T) {
	const want = "d9e453e629f96d121c8891c3dec4efa195b5fbb87eb4dffbb573c2dcaed2baf1"
	for _, csv := range []string{
		"action,runtime,lib,app_key,note\nexclude,openssl,libcrypto*,,OS package\ninclude,openssl,libcrypto.so.3,/opt/apps/payment-gw,keep\n",
		"action,runtime,lib,app_key,note,node\nexclude,openssl,libcrypto*,,other note,\ninclude,openssl,libcrypto.so.3,/opt/apps/payment-gw,,\n",
	} {
		for _, node := range []string{"web-01", "pay-db"} {
			if got := ProcessingKey("pqcota-enrich/v4", node, policyOf(t, csv)); got != want {
				t.Errorf("%s: %s, want the v0.26.1 value %s", node, got, want)
			}
		}
	}
	const none = "6491e42d10706402fff3626a8ee932f29136f244a6541234ce2756087a6bf6ec"
	if got := ProcessingKey("pqcota-enrich/v4", "web-01", nil); got != none {
		t.Errorf("no policy: %s, want %s", got, none)
	}
}

// 노드 규칙을 더하거나 고치거나 지워도 다른 노드의 지문은 같고, 그 노드의 것만 바뀐다. 적용되는 규칙이 하나도
// 없는 노드는 정책이 없을 때와 같은 지문이다.
func TestProcessingKeyOnlyChangesForTheNamedNode(t *testing.T) {
	base := "exclude,openssl,libssl*,,,\n"
	added := base + "exclude,openssl,libcrypto*,,,pay-db\n"
	changed := base + "exclude,openssl,libcrypto.so.3,,,pay-db\n"
	key := func(csv, node string) string {
		return ProcessingKey("pqcota-enrich/v4", node, policyOf(t, "action,runtime,lib,app_key,note,node\n"+csv))
	}
	for _, csv := range []string{added, changed} {
		if key(csv, "web-01") != key(base, "web-01") {
			t.Errorf("a pay-db rule changed the key of web-01:\n%s", csv)
		}
	}
	if key(added, "pay-db") == key(base, "pay-db") || key(changed, "pay-db") == key(added, "pay-db") {
		t.Error("adding or changing a pay-db rule must change the key of pay-db")
	}
	onlyOther := "exclude,openssl,libcrypto*,,,pay-db\n"
	if key(onlyOther, "web-01") != ProcessingKey("pqcota-enrich/v4", "web-01", nil) {
		t.Error("a node with no rule that applies must have the no-policy key")
	}
	// 노드 이름도 판정 조건이다. 같은 규칙을 다른 노드로 옮기면 pay-db의 지문이 바뀐다.
	if key("exclude,openssl,libcrypto*,,,pay-db\n", "pay-db") == key("exclude,openssl,libcrypto*,,,\n", "pay-db") {
		t.Error("a rule for pay-db and the same rule for every node must not share a key")
	}
}
