// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/sign"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/sourceevidence/view"
)

// -source-result: 관측 경로에 저장된 원천 결과 하나를 파일로 꺼낸다(계획 2026-12-17-cbom-export §3).
// 받은 CBOM을 소스 근거로 저장한 경로의 꺼내기는 pqcota-source-evidence --input이 따로 맡는다.

// 꺼낼 수 있는 부분.
const (
	partResult = "result" // 결과 전체(protojson)
	partCBOM   = "cbom"   // cbom_cyclonedx 바이트 그대로
	partRaw    = "raw"    // raw_capture 바이트 그대로
)

var hexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// sourceResultRef — "<hash_rule>:<hash>"를 나눈다. 규칙 이름에는 콜론이 없으므로 마지막 콜론에서 자른다.
// 모양만 본다. 규칙을 아는지는 [checkHashRule]이 따로 본다(모양 오류는 종료 2, 모르는 규칙은 종료 1).
func sourceResultRef(ref string) (rule, hash string, err error) {
	i := strings.LastIndex(ref, ":")
	if i <= 0 || i == len(ref)-1 {
		return "", "", fmt.Errorf(`-source-result takes "<hash rule>:<hash>", as -observation shows them (got %q)`, view.Safe(ref))
	}
	rule, hash = ref[:i], ref[i+1:]
	if !hexHash.MatchString(hash) {
		return "", "", fmt.Errorf("the hash in -source-result must be 64 lowercase hexadecimal characters (got %q)", view.Safe(hash))
	}
	return rule, hash, nil
}

// checkHashRule — 다시 잴 수 있는 규칙만 받는다. 모르는 규칙의 결과를 해시 대조 없이 내보내지 않는다.
func checkHashRule(rule string) error {
	if rule != history.ResultHashRule {
		return fmt.Errorf("hash rule %q is not one this version can check (it checks %s only) — nothing written",
			view.Safe(rule), history.ResultHashRule)
	}
	return nil
}

// errNotWritten — 꺼낼 것이 없거나 대조가 맞지 않아 파일을 만들지 않았다.
var errNotWritten = errors.New("nothing written")

// writeSourceResult — 원천 결과 하나를 찾아 해시를 대조하고, 고른 부분을 파일에 쓴다. 설명은 stderr로 간다.
// 해시 대조는 어느 부분을 꺼내든 결과 전체로 한다 — cbom·raw만 꺼낼 때도 그 바이트가 저장된 결과의 것이어야 한다.
func writeSourceResult(led history.ObservationLedger, rule, hash, part, out string, stderr io.Writer) error {
	if err := checkHashRule(rule); err != nil {
		return err
	}
	sr, err := led.SourceResult(rule, hash)
	if err != nil {
		return fmt.Errorf("reading source result: %w", err)
	}
	if sr == nil || sr.Result == nil {
		return fmt.Errorf("no source result %s:%s in this organization — results loaded before v0.21.0 were not kept, "+
			"and pqcota-prune removes the source results of the observations it deletes", rule, hash)
	}
	sum := sha256.Sum256(sign.Canonical(sr.Result))
	if got := hex.EncodeToString(sum[:]); got != hash {
		return fmt.Errorf("the stored result does not match its hash (got %s) — %w", got, errNotWritten)
	}

	var data []byte
	switch part {
	case partResult:
		if data, err = resultJSON(sr); err != nil {
			return err
		}
	case partCBOM:
		if data = sr.Result.GetCbomCyclonedx(); len(data) == 0 {
			return fmt.Errorf("this result carries no CBOM body (cbom_cyclonedx is empty; a capture with connections only has none) — %w", errNotWritten)
		}
	case partRaw:
		if data = sr.Result.GetRawCapture(); len(data) == 0 {
			return fmt.Errorf("this result carries no raw capture (raw_capture is empty) — %w", errNotWritten)
		}
	}
	if err := writeNew(out, data); err != nil {
		return err
	}

	ws := sha256.Sum256(data)
	collector := sr.CollectorID
	if collector == "" {
		collector = "(not stated)"
	}
	fmt.Fprintf(stderr, "source result %s:%s · node %s · collector %s\n", rule, hash, view.Safe(sr.NodeID), view.Safe(collector))
	fmt.Fprintf(stderr, "  collected %s (from the result) · first stored %s (load time)\n", tsOrNot(sr.CollectedAt), tsOrNot(sr.StoredAt))
	switch part {
	case partResult:
		fmt.Fprintln(stderr, "  the signature in this file is the one on the first copy received. Signatures received on later loads,")
		fmt.Fprintln(stderr, "  and whether each was verified, are in each load attempt (-observation); this file does not stand for them.")
	case partRaw:
		format := sr.Result.GetRawFormat()
		if format == "" {
			format = "(not stated)"
		}
		fmt.Fprintf(stderr, "  raw_format %s\n", view.Safe(format))
	}
	fmt.Fprintf(stderr, "wrote %s (%d bytes) to %s · sha256 %s · the result's hash was checked first\n",
		part, len(data), view.Safe(out), hex.EncodeToString(ws[:]))
	return nil
}

// resultJSON — 결과 전체를 들여쓴 JSON으로. protojson의 출력은 공백이 실행마다 달라질 수 있어 한 번 다듬는다.
// 받은 바이트 그대로가 아니다(저장이 JSONB다). 약속하는 것은 정준 해시가 같은 결과라는 것이다.
func resultJSON(sr *history.SourceResult) ([]byte, error) {
	raw, err := protojson.Marshal(sr.Result)
	if err != nil {
		return nil, fmt.Errorf("encoding the result: %w", err)
	}
	var b bytes.Buffer
	if err := json.Indent(&b, raw, "", "  "); err != nil {
		return nil, fmt.Errorf("encoding the result: %w", err)
	}
	b.WriteByte('\n')
	return b.Bytes(), nil
}

// writeNew — 새 파일에만 쓴다. 있는 파일은 덮어쓰지 않고, 쓰다 실패하면 반쯤 쓴 파일을 지운다.
func writeNew(out string, data []byte) error {
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(out)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(out)
		return err
	}
	return nil
}

func tsOrNot(t time.Time) string {
	if t.IsZero() {
		return "(not stated)"
	}
	return t.UTC().Format(time.RFC3339)
}
