[English](README.md) · 한국어

# cmd/: 인벤토리 진입점

인벤토리 단계의 CLI(Go 바이너리)입니다. 수집기가 관측한 것을 **중앙으로 적재하고**, 쌓인 것을 읽기 전용으로 **다시 읽습니다.** 다섯 범주로 나뉩니다.

**모든 명령은 `--version`(또는 `-version`) 하나만 주면 판을 한 줄로 냅니다.** 예를 들면 `pqcota-ingest v0.29.0 (go1.26.12 linux/amd64)`이고, 다른 일은 하지 않습니다. 릴리스가 아닌 빌드는 `not a release build`라고 적습니다. 소스 커밋은 이 줄이 아니라 릴리스 manifest에 있습니다. 다른 인자와 함께 주면 `--version`도 여느 인자처럼 읽힙니다.

## 데이터베이스 준비

테이블은 **다른 명령이 데이터베이스를 쓰기 전에 한 번, 그리고 판을 올릴 때마다** 만듭니다.

```bash
PQCOTA_DSN='postgres://pqcota_schema@db.example:5432/pqcota' pqcota-inventory -init-schema
PQCOTA_DSN='postgres://pqcota_schema@db.example:5432/pqcota' pqcota-records -init-schema
```

- `pqcota-inventory -init-schema`는 인벤토리의 테이블(이력, 머신 메타데이터, 소스 근거)을 만듭니다. [`pqcota-records -init-schema`](https://github.com/randyinthedev-hash/pqcota-provisioning/blob/main/cmd/README.ko.md#pqcota-records)는 프로비저닝 기록 테이블을 만듭니다.
- 둘 다 **한 트랜잭션**으로 돕니다. 어느 단계든 실패하면 아무것도 바뀌지 않고 종료 상태 1로 끝납니다. 마지막 줄 `schema ready: …`는 모든 테이블을 만들고 확인한 뒤에만 나옵니다.
- 변경을 커밋하는 도중 연결이 끊기면 변경이 반영됐는지 알 수 없습니다. 그렇게 알리고 종료 상태 1로 끝납니다. 연결을 복구한 뒤 다시 실행합니다. 다시 실행해도 문제없습니다.
- 다시 실행하면 있던 테이블과 데이터는 그대로 두고, 새 판에 필요한 것만 더합니다.
- **v0.28.0으로 올린 뒤에는 다시 실행합니다.** 이 판은 이력 복원용 테이블 둘(`pqcota_observation_restores`, `pqcota_restore_closures`)을 더합니다. 테이블이 생기기 전에는 조회 명령과 쓰는 명령이 멈추고 `-init-schema`를 실행하라고 안내합니다. v0.28.0부터 `pqcota-inventory -init-schema`가 다루는 테이블은 모두 17개입니다. 빈 데이터베이스에서는 `schema ready: 17 created, 0 already present`라고 알립니다.
- **v0.29.0으로 올린 뒤에도 다시 실행합니다.** 이 판은 스냅샷 테이블에 열 하나(`content_hash_v2`, 2판 내용 지문)를 더합니다. 열이 생기기 전에는 조회 명령이 멈추고 `-init-schema`를 실행하라고 안내합니다. 테이블 수는 17개 그대로입니다.
- `PQCOTA_AUTO_DDL`은 보지 않습니다. `PQCOTA_DSN` 없이 실행하거나 조회 옵션·인자와 함께 쓰면, 접속하지 않고 종료 상태 2로 거부합니다.

**조회 명령은 테이블을 만들지 않습니다**(`pqcota-inventory`, `pqcota-source-evidence`, `pqcota-records`). 테이블이나 열이 없으면 멈추고 `-init-schema`를 실행하라고 안내합니다. 계정에 권한이 없으면 어느 권한인지 알려 주고, 초기화를 권하지 않습니다.

권한은 **세 역할**로 나눕니다. 이름은 예입니다.

| 역할 | 권한 | 실행하는 것 |
|---|---|---|
| `pqcota_schema` | 스키마의 `USAGE`와 `CREATE`. 테이블의 소유자가 됩니다 | `-init-schema` |
| `pqcota_write` | 스키마의 `USAGE`, 테이블의 `SELECT`·`INSERT`·`UPDATE`·`DELETE`, 시퀀스의 `USAGE` | 적재와 기록 명령(`pqcota-ingest`, `pqcota-cbom-ingest`, `pqcota-prune`, `pqcota-hosts`, `pqcota-profile`, `pqcota-provision`). `PQCOTA_AUTO_DDL=0`으로 실행합니다 |
| `pqcota_read` | 스키마의 `USAGE`, 테이블의 `SELECT` | 조회 명령, `pqcota-approve` |

`pqcota_write`에는 `PQCOTA_AUTO_DDL=0`을 설정합니다. 설정하지 않으면 쓰는 명령이 저장소를 열 때마다 스키마 문을 직접 실행하는데, 그것은 테이블의 소유자만 할 수 있습니다.

권한은 두 번에 나눠 줍니다. `GRANT … ON ALL TABLES`는 지금 있는 표에 적용되고, `ALTER DEFAULT PRIVILEGES`는 그 역할이 나중에 만드는 표에 적용됩니다. 테이블이 이미 있는 데이터베이스에는 앞의 것이 필요합니다. 뒤의 것만으로는 이미 있는 표에 권한이 생기지 않습니다.

```sql
GRANT USAGE, CREATE ON SCHEMA public TO pqcota_schema;
GRANT USAGE ON SCHEMA public TO pqcota_write, pqcota_read;
-- 지금 있는 테이블과 시퀀스(초기화한 뒤, 그리고 기존 설치를 옮길 때)
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO pqcota_write;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO pqcota_write;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO pqcota_read;
-- 앞으로 pqcota_schema가 만드는 테이블과 시퀀스
ALTER DEFAULT PRIVILEGES FOR ROLE pqcota_schema IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO pqcota_write;
ALTER DEFAULT PRIVILEGES FOR ROLE pqcota_schema IN SCHEMA public GRANT USAGE ON SEQUENCES TO pqcota_write;
ALTER DEFAULT PRIVILEGES FOR ROLE pqcota_schema IN SCHEMA public GRANT SELECT ON TABLES TO pqcota_read;
```

**pqcota 테이블이 이미 있는 데이터베이스.** 테이블은 그 소유자만 바꿀 수 있습니다. 그래서 새 역할로 `-init-schema`를 실행하면, 스키마의 `CREATE`가 있어도 `must be owner of table …`로 실패합니다. 바뀌는 것은 없습니다. 둘 중 하나를 고릅니다.

- **지금 소유자로 초기화합니다.** 테이블을 만든 역할을 스키마 역할로 씁니다. 한 역할이 테이블을 모두 가졌을 때만 됩니다.
- **소유권을 스키마 역할로 옮깁니다.** 각 테이블의 소유자(또는 슈퍼유저)가 `ALTER TABLE <표> OWNER TO pqcota_schema`를 실행합니다. 실행하는 쪽은 `pqcota_schema`의 구성원이어야 합니다. 테이블의 시퀀스와 인덱스는 테이블을 따라 옮겨집니다. `REASSIGN OWNED BY <옛 역할> TO pqcota_schema`는 그 역할이 데이터베이스에서 가진 것을 pqcota 테이블이 아닌 것까지 모두 옮기므로, pqcota만 쓰는 데이터베이스에서만 씁니다.

누가 어느 테이블을 가졌는지는 `SELECT tablename, tableowner FROM pg_tables WHERE tablename LIKE 'pqcota\_%';`로 봅니다. 옮긴 뒤에는 위의 `GRANT … ON ALL …` 줄을 실행하고 `-init-schema`를 한 번 실행합니다.

## ① 적재: 가져온 결과를 이력에 쌓기

**`pqcota-ingest`는 디렉터리 하나에서** 수집기가 만든 `CollectionResult` JSON 파일을 읽어 범위 게이트 → 정규화 → 추가만 가능한 이력의 순서로 적재합니다. 아래 조회 명령이 읽는 데이터가 이렇게 만들어집니다.

파일을 그 디렉터리에 모으는 일은 **사용자의** 몫입니다. 데모에서는 Ansible이 각 노드에서 [수집기](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/cmd/README.ko.md#pqcota-hosts)를 실행하고 결과를 컨트롤러로 가져옵니다.

### `pqcota-ingest`

```
pqcota-ingest [-scope-assets <csv>] <results-dir> [scope-master-file]
pqcota-ingest -verify-keys <results-dir>
```

| 인자 · 옵션 | 하는 일 |
|---|---|
| `<results-dir>` | `*.json`(객체 하나)과 `*.jsonl`(한 줄 = 결과 하나)을 모두 읽습니다. **형식은 확장자가 아니라 내용으로 정합니다.** jvm attach 경로는 노드마다 JVM 여러 개를 JSONL로 내보냅니다. 입력 하나라도 해독하지 못하면 **적재하지 않고 멈춥니다.** 절반만 들어가면 빠진 자산과 원래 없는 자산을 구분할 수 없기 때문입니다 |
| `[scope-master-file]` | 노드 등록 게이트입니다. 주지 않으면 게이트를 건너뜁니다 |
| `-scope-assets <csv>` | 자산 범위: 등록된 노드 안에서 계속 관리할 자산만 남깁니다(아래) |
| `-verify-keys` | 수집기 ID에 묶은 키나 키 파일로 옮길 때 쓰는 점검입니다. 아무것도 저장하지 않고 등재 게이트도 적용하지 않습니다. 결과마다 수집기 ID, 노드, 서명 여부, 맞은 키의 지문(키 파일이면 줄 번호도), 판정을 출력합니다. 거부될 결과가 있으면 종료 상태 1입니다. 절차: [결합 형식으로](https://github.com/randyinthedev-hash/pqcota/blob/main/docs/environment-variables.ko.md#기존-배포를-결합-형식으로-옮기기), [키 파일로](https://github.com/randyinthedev-hash/pqcota/blob/main/docs/environment-variables.ko.md#수집기-결합에서-키-파일로-옮기기) |

| 환경변수 | 하는 일 |
|---|---|
| `PQCOTA_DSN` | Postgres 접속 문자열입니다([형식](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/cmd/README.ko.md#pqcota-hosts)). 없으면 메모리 요약만 나오고 아무것도 저장하지 않습니다 |
| `PQCOTA_VERIFY_KEY` | 결과 서명을 검증할 키입니다. `<collector-id>:<공개 키>` 항목(쉼표로 구분)으로 적으면 결과마다 그 결과가 적은 수집기의 키로만 검증하고, **서명이 언제나 필수가 됩니다.** 공개 키만 나열하면 기존 형식입니다. 등록된 키 가운데 아무것으로나 맞으면 어느 수집기든 통과하고 경고를 냅니다. 값이 틀리면 결과를 읽기 전에 상태 2로 멈춥니다. 키 쌍은 [`pqcota-keygen`](https://github.com/randyinthedev-hash/pqcota-common/blob/main/cmd/README.ko.md#pqcota-keygen)이 만들고, 짝이 되는 개인 키는 **노드의 수집기가** 씁니다. [자세히](https://github.com/randyinthedev-hash/pqcota/blob/main/docs/environment-variables.ko.md#키를-수집기-id에-묶기) |
| `PQCOTA_VERIFY_KEY_FILE` | 키마다 노드와 수집기 ID를 묶은 키 파일입니다(줄마다 `<노드 ID> <수집기 ID 목록> <공개 키>`). 결과는 자기가 적은 노드에서 그 수집기 줄에 적힌 키로만 검증하고, 결과의 연결 간선은 그 노드에서 나가야 합니다. 명령이 시작할 때 한 번 읽습니다. `PQCOTA_VERIFY_KEY`와 함께 설정할 수 없고, 파일이 틀리면 결과를 읽기 전에 상태 2로 멈춥니다. 파일은 운영자가 소유하고 이 계정은 읽기만 합니다. 이 계정이 파일에 쓸 수 있으면 경고합니다. [자세히](https://github.com/randyinthedev-hash/pqcota/blob/main/docs/environment-variables.ko.md#키를-노드에-묶기) |
| `PQCOTA_REQUIRE_SIGNATURE` | `1`이면 확인할 키가 없을 때 **적재를 시작하지 않습니다.** 없으면 확인을 건너뛰지만 그 건수를 "서명 확인 안 함"으로 따로 보고합니다. 통과한 것과 같은 자리에 놓지 않습니다. 수집기 ID에 묶은 키를 쓰면 이 값과 상관없이 서명이 필수입니다 |
| `PQCOTA_ORG` | 이 적재가 속한 조직입니다(소문자, 숫자, 하이픈, 2–64자). 없으면 `default`에 묶입니다. **저장소를 여는 모든 명령이 같은 값을 보아야 합니다.** 읽는 쪽과 쓰는 쪽이 다르면 데이터는 있는데 보이지 않습니다 |
| `PQCOTA_REQUIRE_ORG` | `1`이면 조직 없이는 저장소를 열 수 없습니다. 이름으로 `default`도 쓸 수 없습니다(예약어입니다). 여러 조직이 저장소 하나를 나눠 쓰는 배포를 위한 것으로, 한번 섞이면 다시 나눌 수 없으므로 **여는 시점에** 막습니다 |
| `PQCOTA_AUTO_DDL` | `0`이면 쓰는 명령이 테이블을 만들거나 고치지 않습니다. 테이블이나 열이 없으면 오류로 멈춥니다. 이력, 메타데이터, 소스 근거, 프로비저닝 기록 테이블 모두에 해당합니다. 연결이 엉뚱한 곳을 가리킬 때 새 빈 테이블을 만들어 거기에 쓰는 일을 막습니다. 테이블은 [`-init-schema`](#데이터베이스-준비)로 만듭니다 |

> **`PQCOTA_DSN`을 주었는데 저장소를 열 수 없으면 멈춥니다.** v0.1.x는 메모리로 물러나 계속 진행했고,
> 그러면 화면에는 성공이 찍히는데 데이터는 프로세스와 함께 사라졌습니다. DSN을 준다는 것은 영속을 요청한다는 뜻입니다.

**같은 결과를 다시 적재해도 새 관측이 생기지 않습니다**(v0.21.0부터). 적재할 때마다 노드의 결과를 **원천 결과**로 저장합니다. 서명 대상 내용의 SHA-256(v0.26.1부터 `pqcota-result-canonical/v2`, 그전에는 `pqcota-result-canonical/v1`. 서명 값 자체는 들지 않음), 수집기, 결과에 적힌 시각(`collected_at`), 처음 받은 사본입니다. v0.26.1 전에 저장한 원천 결과는 v1 해시를 그대로 두고, 같은 결과를 다시 적재하면 그 행으로 돌아갑니다. 한 적재에서 한 노드가 받은 결과가 관측 하나이고, 폴더에 같은 결과가 두 번 있으면 한 번으로 셉니다. 같은 결과 묶음을 같은 규칙 판·자산 스코프로 다시 적재하면 기존 관측을 돌려줍니다. 요약에 `reused: N node(s)`가 나오고, 새로 저장하는 것이 없으며, 노드의 현재 스냅샷도 움직이지 않습니다. 적재 시도는 그래도 모두 남깁니다. 결과마다 받은 서명, 검증했는지와 그 방식, 맞은 키의 지문(키 자체는 아님)을 함께 남깁니다. 같은 결과를 다른 규칙 판이나 자산 스코프로 적재하면, 처음 관측의 재처리라고 표시한 새 관측이 생깁니다. 예전에 쓴 규칙 판이나 자산 스코프로 되돌아가도(X, Y, 다시 X) 새 관측이 생기므로, 노드의 현재 스냅샷은 마지막 적재의 조건을 따릅니다(v0.27.0부터. v0.26.1까지는 마지막 적재가 첫 X의 관측을 돌려주어 현재 스냅샷이 Y에 남았습니다). 새 결과 뒤에 옛 결과를 다시 보내면 지금처럼 그 결과의 관측을 돌려주고 현재 스냅샷은 그대로입니다. `pqcota-inventory -observations`와 `-observation`으로 봅니다.

**서명은 두 가지 꼴입니다**(v0.26.1부터). v0.26.1 수집기는 필드마다 길이를 적은 꼴에 서명하고, 서명은 `ed25519-c2:`로 시작합니다. 그전 수집기의 서명은 `ed25519:`로 시작하고 지금도 검증하지만, 결과의 서명 대상 바이트를 한 가지로만 되읽을 수 있을 때만 받습니다. 그렇지 않은 결과는 필드를 밝혀 거부합니다. 예를 들면 `the v1 signed form of this result is ambiguous: envelope.machine.ips[0] is empty`입니다. v0.26.1 수집기로 다시 수집하세요. 고치지 않은 수집기의 결과가 거부되는 것은 값에 옛 꼴이 한 가지로 담지 못하는 문자가 들어 있을 때뿐입니다.
- 통신 기록의 노드 ID에 `>`, 상대 노드 ID에 `@`
- 통신 기록의 주소·그룹·cipher·앱 키 종류에 `/`
- 통신 기록의 어느 필드든 줄바꿈이나 NUL 문자, 봉투·형식 문자열·CBOM·완전성 메모에 NUL 문자
- 머신 식별 필드에 `|`나 NUL 문자, IP 목록에 `,`나 빈 항목
- 올바르지 않은 시각, 또는 1970-01-01T00:00:00Z 정각

`-verify-keys`는 결과마다 어느 꼴로 서명했는지(`v2`, `v1`, `no`) 보이고, 판정에 이 사유를 적습니다.

**v0.26.1 전에 저장한 원천 결과는 같은 결과일 때만 다시 씁니다.** 받은 결과가 해시로 저장된 행과 맞으면(v2 해시, 또는 v0.26.1 전에 저장한 행의 v1 해시) 먼저 저장본과 받은 결과를 v2 꼴로 맞대 봅니다. 다르면 그 노드에는 아무것도 쓰지 않습니다. 이번 적재에서 받은 그 노드의 결과 모두입니다. 다른 노드는 그대로 적재합니다. 그 노드의 변경을 되돌린 뒤 `source-conflict` 종류의 거부 기록을 v2 해시와 그 규칙으로 남깁니다. 명령은 종료 상태 1로 끝나고, 표준 오류에 노드, 해시 규칙과 해시, 저장본을 처음 저장한 때를 적습니다. 거부 기록을 쓰지 못했으면 그것도 표준 오류에 적습니다.

등록되지 않은 노드의 결과는 거부하고 저장하지 않습니다. **거부 기록**(노드, 수집기, 사유, 내용 지문)만 남기며, DB가 있으면 거기에 남습니다.

> **지금 구현이 노드의 최신 스냅샷을 만드는 방식.** 한 번의 적재에 나온 노드마다, **그 적재에 담긴 결과만으로** 최신 스냅샷을
> 만듭니다. 그 노드의 이전 스냅샷에 있던 항목이나 연결을 자동으로 이어 붙이지 않습니다. 그 적재에 나오지 않은 노드는
> 최신 스냅샷을 그대로 유지합니다.
>
> 그래서 한 노드의 결과를 일부만 적재하면(예: JVM 결과만), 제출하지 않은 자산과 연결이 최신 조회에서 빠지고
> 비교(`pqcota-inventory -diff`)에서 `removed`로 나타날 수 있습니다. 지금은 제출하지 않은 계층이 늘 갭으로 표시되지는
> 않습니다. 그러니 **이것을 자산이 제거되었다거나 연결이 없다는 증거로 읽지 마세요.** 이전 스냅샷은 이력에 남아 있고
> `-snapshot`으로 읽을 수 있습니다.
>
> 최신 조회가 빠짐없이 보이게 하려면, 한 노드에 대해 보여 주려는 결과를 같은 적재에 함께 넣으세요.
>
> ```
> # 여러 노드의 결과(OpenSSL, JVM, 네트워크)를 한 폴더에 모아 한 번에 적재
> ls results/
> pay-app-jca.jsonl  pay-app-net.json  pay-app-openssl.json  web-gw-net.json  web-gw-openssl.json ...
> pqcota-ingest results/
> ```

### `pqcota-declare-attribution`

```bash
pqcota-declare-attribution [--out <dir>] <attribution.csv>   # CSV: node_id,dst,app_key
pqcota-ingest <dir>                                          # load into the declaration lane
```

네트워크 관측은 **캡처하는 순간 소켓이 살아 있어야** 앱을 찾을 수 있습니다. 붙었다가 금방 끊기는 연결(배치 작업, 헬스 체크, cron, SSH)은 그 창 밖에 있어서 `app_key`가 빈 채로 남습니다. 조회 화면에 `@?`로 보이는 빈칸이 그것입니다. 운영자가 이 명령으로 그 빈칸을 채웁니다.

| | |
|---|---|
| `node_id` | 관측한 호스트(연결 간선의 src) |
| `dst` | 상대방. 연결 간선에 출력된 그대로입니다. `pqcota-inventory -snapshot`에 나옵니다. **포트를 따로 적지 마세요.** 계약이 `dst_addr`를 `"ip:port"`로 정의하므로 이미 들어 있고, 두 곳에 적으면 경고 없이 한쪽이 틀어질 수 있습니다 |
| `app_key` | 이 연결 간선을 연 앱 |

**그대로 실행해 볼 수 있는 샘플**은 [examples/inventory](../examples/inventory/README.ko.md#pqcota-declare-attribution-관측이-귀속하지-못한-연결-간선의-앱을-사람이-적기)([attribution.csv](../examples/inventory/attribution.csv))에 있습니다.

> **관측을 고치지 않습니다.** 선언은 자기만의 레인(`detection_method=UNSPECIFIED`)에 쌓이고,
> 합치는 일은 **조회할 때 화면에서** 일어납니다. 관측이 이미 찾은 앱은 덮어쓰지 않고 **빈칸만** 채우며,
> 채운 것은 `@app(declared)`로 건수와 함께 표시합니다.
>
> 저장소에서 둘을 나눠 두는 까닭은 두 가지입니다. 서명이 `app_key`를 포함하므로 고치면 수집기가 서명한 것과 달라지고,
> 원본에서 다시 계산하면 저장된 값과 달라집니다.

### 자산 범위 (`-scope-assets`)

노드를 등록했다고 **그 안에서 관측된 모든 것**이 관리 대상이 되지는 않습니다. 시스템 기본 라이브러리나 패키지가 끌어온 런타임이 섞이면 인벤토리가 잡음에 잠깁니다. 계속 지켜볼 것은 **사용자가 선언하고**, 도구는 그것을 강제합니다.

> **`node` 칸을 쓰기 전에, 그 정책 파일을 읽는 `pqcota-ingest`를 모두 올립니다**(v0.27.0부터). v0.26.1 이하의 적재기는 여섯째 칸을 버리므로, 한 노드에만 걸려던 규칙을 **모든 노드**에 겁니다. 한 노드용 `exclude`가 모든 노드에서 그 자산을 뺍니다.

```csv
action,runtime,lib,app_key,note,node
exclude,*,*,/usr/bin/python*,the package's python runtime — not a managed target,
exclude,openssl,libcrypto.so.*,*,exclude this whole family,
include,openssl,libcrypto.so.3,/opt/apps/payment-gw,an exception for the payment gateway only,
exclude,openssl,libcrypto*,,"OS package, managed by the OS",pay-db
```

- `runtime`·`lib`·`app_key`에서 빈 셀과 `*`는 모두 "전부"를 뜻합니다. 패턴은 glob입니다. 규칙이 없으면 **전부 관리합니다**(기본이 포함).
- **일치하는 마지막 규칙이 정합니다.** 모든 자산은 관리 대상에서 시작하고, 규칙을 위에서 아래로 읽으며 일치하는 규칙마다 제외(`exclude`)나 관리(`include`)로 바꿉니다. 그래서 `exclude` **뒤에** 둔 `include`는 뺀 계열에서 하나를 남기고, `include` 뒤에 둔 `exclude`는 그 `include`를 이깁니다.
- 공유 `.so`는 쓰는 앱이 여럿이므로, 그중 **하나라도 일치하면** 규칙이 적용됩니다.
- **`node`는 규칙을 한 노드에만 겁니다**(v0.27.0부터). 값을 스냅샷의 노드 ID(결과의 `target_node_id`, `-history`가 보이는 ID)와 정확히 비교합니다. 패턴이 아닙니다. **빈 셀만 모든 노드**이고, `*`는 `*`라는 노드 ID입니다. 여러 노드에 걸려면 노드마다 규칙을 한 줄씩 씁니다. 위의 마지막 줄은 `pay-db`에서만 `libcrypto`를 빼고, 다른 노드의 같은 라이브러리는 계속 관리합니다. 다른 규칙과의 순서는 여느 규칙과 같이 따집니다.
- **`node` 칸은 헤더에 그 이름이 있을 때만 읽습니다.** 헤더가 `action,runtime,lib,app_key,note`이거나 헤더가 없는 파일은 다섯 칸입니다. 그 칸 수를 넘는 값이 있거나, 헤더의 이름·순서가 다르면 저장소를 열기 전에 행과 칸 번호를 알리며 종료 상태 2로 멈춥니다. 아무것도 저장하지 않습니다. 메모에 쉼표가 있으면 큰따옴표로 감쌉니다. 예전 판은 쉼표 뒤를 버렸습니다.
- 이번 적재에 결과가 없는 노드를 가리키는 규칙이 있으면 요약에 `note:` 한 줄이 나옵니다(오타를 잡기 위한 것). 다른 동작은 바뀌지 않고 종료 코드도 그대로입니다.
- 한 노드의 규칙을 바꾸면 그 노드만 다시 처리합니다. 다른 노드는 같은 결과를 다시 적재해도 기존 관측을 돌려줍니다(`reused`).
- **제외는 "없음"이 아닙니다.** 적재 요약과 인벤토리 뷰가 몇 건을 뺐는지 알립니다. 알리지 않고 사라지면 인벤토리가 "그런 자산은 없다"고 거짓을 알리게 됩니다.

## ② CBOM 수용: 외부 도구가 만든 결과 가져오기

수집기가 **직접 관측하는** 런타임이라도 그 소스와 빌드 산출물은 **스캔하지 않고 위임합니다.** pqcota는 사용자의 CI에서 CBOMkit이 만든 표준 CycloneDX를 **받아서** 검증하고 정규화해 적재합니다. pqcota가 CBOMkit을 실행하지는 않습니다. → [discovery/README ②](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/README.ko.md)

### `pqcota-cbom-ingest`

```
pqcota-cbom-ingest <cbom.json | -> <target-node-id>
```

CycloneDX를 받아서 검증하고 적재합니다. 규격에 맞지 않으면 거부하고 저장하지 않습니다.

| 인자 | 하는 일 |
|---|---|
| `<cbom.json>` | 받을 CycloneDX 파일입니다. `-`는 표준 입력입니다(아래 CI 주입) |
| `<target-node-id>` | 그 CBOM을 어느 노드의 자산에 고정할지 정합니다 |

`env PQCOTA_DSN`이 있으면 Postgres에 영속하고, 없으면 메모리 요약만 출력합니다.

> **거부는 판단이 아니라 결정적인 검증입니다.** 지금 거부하는 이유는 하나입니다. **규격에 맞지 않는 구조**(깨진 JSON · CycloneDX(`bomFormat`)가 아님 · 지원하지 않는 `specVersion`)입니다. `ImportCBOM`은 서명 검증을 첫 게이트로 두지만, 이 명령에는 키를 줄 자리가 없어서 그 게이트가 서지 않으며, 명령은 실행할 때마다 stderr로 그렇게 알립니다. 둘 다 기계적으로 결정됩니다. 반대로 `target_node_id` 바인딩이 없는 것은 **거부가 아니고** 범위 판정으로 보내집니다. `pqcota:` 속성이 없는 자산도 **거부가 아니고**, 강도를 알 수 없는 채로 파싱하지 않을 뿐입니다. "믿을 수 없는 것은 버리되, 보지 못했다고 없다고 하지는 않는다."

`ImportCBOM`은 구조와 고정 대상을 검증합니다(서명 게이트는 연결되어 있지 않습니다. 위의 설명을 보세요). 통과한 것은 관측 레인(`detection_method=source/artifact`)을 거쳐 위와 같은 이력으로 모입니다. 어댑터: `pkg/inventory/ingest`.

> **`pqcota-ingest`에 적은 주의가 여기에도 해당합니다.** 런타임으로도 관측하는 노드 이름으로 외부 CBOM을 적재하면, CBOM의
> 항목만 담은 스냅샷이 그 노드의 최신 스냅샷이 됩니다. 런타임 스냅샷은 이력에 남지만, 최신 조회와 provisioning의 before 캡처는
> CBOM 스냅샷을 읽습니다. 최신 스냅샷을 대상으로 비교하면 CBOM 스냅샷과 비교하게 됩니다. 명시한 과거 스냅샷끼리의 비교는
> 영향을 받지 않습니다. 계획이 런타임 스냅샷을 명시해 가리키면 그 스냅샷을 그대로 찾습니다. CBOM을 런타임 조회에서 아예
> 떼어 두려면 소스 근거로 적재하세요(`--source-evidence`, 아래).

> **CI 파이프라인에서 주입하기**: CBOMkit의 출력을 중간 파일 없이 바로 파이프로 넘길 수 있습니다(GitHub Actions, GitLab CI 등).
> ```bash
> cbomkit scan ./repo | pqcota-cbom-ingest - cmdb://payment-gw
> ```
> CI는 무엇을 빌드하는지 알고 있으므로 여기서 `target-node-id`를 고정합니다(고정이 없으면 범위 판정으로 보내집니다. [pqcota-discovery README](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/README.ko.md)를 보세요).

### 소스 근거: `pqcota-cbom-ingest --source-evidence`

```
pqcota-cbom-ingest <cbom.json | -> [target-node-id] --source-evidence
                   [--preset <id>] [--source-map <file>] [--allow-unmatched-rules] [--dry-run] [--json]
```

`--source-evidence`를 주면 CBOM으로 스냅샷을 만들지 **않습니다.** CBOM이 보고한 암호 항목과 그 항목의 소스 위치를 검토용
**소스 근거**로 보관합니다. 런타임 조회, 이력, provisioning의 before 캡처는 바뀌지 않습니다. 이 플래그가 없으면 위에 적은 대로
동작합니다.

조직마다 한 트랜잭션으로 네 가지를 저장합니다. 받은 그대로의 CBOM, 쓴 매핑 파일(아래), 변환 결과, 수신 기록입니다. 같은 CBOM을
같은 매핑으로 다시 받으면 수신 기록만 하나 늡니다. 저장한 것은 [`pqcota-source-evidence`](#pqcota-source-evidence)로 읽습니다.

| 옵션 | 하는 일 |
|---|---|
| `[target-node-id]` | 선택입니다. 받은 값을 그대로 수신 기록에 적고, 스코프 마스터와 **대조하지 않습니다** |
| `--dry-run` | 변환해서 미리보기를 보여 줍니다. 아무것도 쓰지 않고 데이터베이스도 열지 않습니다 |
| `--json` | 기계가 읽는 출력입니다(`format: "pqcota-source-evidence/v1"`, `kind: "ingest"`). 저장했는지, 어디에 했는지(`storeKind`, `persistent`), 거부했다면 그 이유(`refusals`)를 담습니다 |
| `--preset <id>` | 내장 매핑을 적용합니다. 목록은 `pqcota-source-evidence --presets`로 봅니다 |
| `--source-map <file>` | 직접 쓴 매핑 파일을 적용합니다(최대 256 KiB) |
| `--allow-unmatched-rules` | 이 CBOM에서 하나도 맞지 않은 매핑 규칙을 받아들입니다. 그 규칙에서 나온 위치가 없을 뿐입니다 |

**무엇을 읽나.** `cryptographic-asset` 컴포넌트의 CycloneDX 표준 필드(이름, 자산 종류, OID, 알고리즘 속성,
`evidence.occurrences`)는 늘 읽습니다. 다른 컴포넌트는 세기만 합니다. `properties`는 도구가 낸 값으로 보관하고, pqcota의 판정으로
보이지 않습니다. 위치는 **검토할 보고 위치**로 보입니다. CBOM이 호출인지 선언인지 주석인지 말하지 않으므로 pqcota도 말하지
않습니다. 줄과 열은 보고된 값 그대로 보이고, 몇부터 세는지 알 때만 1부터 세는 값으로 바꿉니다. 표준 `line` 필드는 시작 값을
정하지 않으므로 보고된 값 그대로 보입니다.

**실제 도구 출력으로 확인한 것.** 표준 필드는 다음 도구들의 실제 출력으로 확인했습니다.

| 도구 | 입력 | pqcota가 읽은 것 | 어디까지 |
|---|---|---|---|
| CBOMkit(`cbomkit-action` v2.3.0) | 확인용으로 직접 작성한 Java 21 예제, CycloneDX 1.6 | 프리셋 없이 `evidence.occurrences.location`과 `line` | pqcota v0.12.0에서 계획이 고른 위치가 승인을 거쳐 생성 기록까지 같은 참조로 남았습니다(가이드가 있을 때와 없을 때 모두) |
| CBOMkit(`cbomkit-action` v2.3.0) | 확인용으로 직접 작성한 Python 3.13 예제(`pyca/cryptography` 50.0.2), CycloneDX 1.6 | 프리셋 없이 `evidence.occurrences.location`과 `line` | pqcota v0.12.0에서 계획이 고른 위치가 검토·서명·생성 기록까지 같은 참조로 남았습니다. 가이드 없이 확인했습니다 |
| CryptoScan 1.5.0 | 확인용으로 직접 작성한 C 예제(OpenSSL 3 EVP), CycloneDX 1.6 | 프리셋 없이 `evidence.occurrences.location`과 `line`(도구의 `symbol`도 보존) | pqcota v0.12.0에서 같습니다. 가이드 없이 확인했습니다(이 코드에 맞는 가이드가 카탈로그에 없습니다) |

CBOMkit, Java 예제:

- CBOM에 들어 있던 위치는 14개입니다. 예제에 기대 위치로 표시해 둔 호출 여섯 곳은 모두 그 줄 그대로 보고됐습니다.
- 경로와 줄은 도구가 보고한 값 그대로 보존됩니다. 경로는 도구에 소스를 붙인 자리(`ws/`)로 시작하고, 줄은 몇부터 세는지 적혀 있지 않아 모름으로 보입니다.
- **이번 실행의 한계:** 알고리즘 이름을 변수로 넘긴 키 생성기는 보고되지 않았고, 256비트 AES-GCM 키를 128비트로 보고했습니다. **이전 실행에서 본 것**(2026-11-10, 같은 판, 다른 코드): Bouncy Castle 경량 API(`MLKEMGenerator` 등) 호출이 보고되지 않았습니다.

CBOMkit, Python 예제:

- 통합 CBOM의 `evidence.occurrences`에 들어 있던 위치 6개를 프리셋 없이 모두 읽었습니다. 이 위치들이 가리킨 서로 다른 소스 줄은 3곳이고, 모두 키 생성 호출입니다(AES-GCM 키, RSA-3072 키, EC P-256 키).
- 계획에서 참조한 위치는 27행의 RSA-3072 키 생성이고, 그 참조가 검토·서명·생성 기록까지 유지됐습니다.
- **이번 실행의 한계:** 이 예제에서는 암호화, RSA-OAEP 문서 키 감싸기, 서명, 해시 호출이 보고되지 않았습니다.

CryptoScan, C 예제:

- CBOM에 들어 있던 위치는 3개입니다. 기대 위치 가운데 두 곳이 그 줄 그대로 보고됐습니다. 키 생성 호출 둘이고, 알고리즘 이름 문자열 `"RSA"`와 `"P-256"` 자리입니다.
- **이번 실행의 한계:** OpenSSL EVP 호출(AES-GCM 암호화, RSA-OAEP 키 감싸기, ECDSA 서명)은 보고되지 않았고, `#include <openssl/rsa.h>` 줄이 위치로 보고됐습니다. 2026-11-10에 같은 판, 같은 입력으로 돌렸을 때도 같았습니다.
- C만 확인했습니다. C++는 확인하지 않았습니다.

각 행은 도구 판 하나가 예제 하나에서 보고한 결과입니다. 도구의 탐지 범위를 말하는 것이 아닙니다.

**매핑.** 소스 위치를 `evidence.occurrences`가 아니라 `properties`에 넣는 도구가 있습니다. 매핑은 그 위치를 어디서 읽을지
알려 줍니다. 내장 프리셋은 둘입니다.

| 프리셋 | 확인한 출력 | 읽는 것 |
|---|---|---|
| `cdxgen-dotnet-sourcelocation@1` | cdxgen 13.7.0, .NET 8 프로젝트 | `cdx:crypto:sourceLocation`(`path:line:column`, 컴포넌트마다 여러 개) |
| `dosai-cyclonedx-location@1` | dosai 5.0.0.0 CycloneDX 출력, .NET 8 프로젝트 | `cryptographic-asset` 컴포넌트의 `dosai:location` |

프리셋은 표에 적은 도구 판으로만 확인했습니다. 둘 다 줄은 1부터 세고, 열은 시작 값과 단위가 `unknown`이라 보고된 값 그대로
보입니다. 다른 도구라면 매핑 파일을 씁니다.

```json
{
  "format": "pqcota-source-map/v1",
  "id": "my-scanner",
  "revision": "1",
  "rules": [
    {
      "id": "source-location",
      "componentTypes": ["cryptographic-asset"],
      "locations": {
        "from": "component",
        "combined": {"property": "my:sourceLocation", "each": true, "parser": "path:line:column"},
        "lineBase": 1,
        "columnBase": "unknown",
        "columnUnit": "unknown"
      }
    }
  ]
}
```

- `combined`는 값 하나에 위치 전체가 든 property를 읽습니다. 파서는 `path:line`과 `path:line:column`입니다. 숫자를 오른쪽부터
  떼므로 `C:\src\a.cs:12:5`도 읽힙니다. `"each": true`가 없는데 한 컴포넌트에 값이 여럿이면 오류입니다.
- `combined` 대신 `file`(필요하면 `line`, `column`도)로 값을 따로 읽을 수 있습니다. 각각 `{"property": "<이름>"}`이나
  `{"pointer": "<컴포넌트 안의 JSON Pointer>"}`로 적습니다. `"array": "<pointer>"`를 더하면 배열의 요소마다 위치를 하나씩 읽습니다.
- `lineBase`는 꼭 적습니다. `0`, `1`, `"unknown"` 가운데 하나입니다. 열을 읽으면 `columnBase`와 `columnUnit`(`byte`, `utf16`,
  `codepoint`, `unknown`)도 적습니다. 확인하지 않았으면 `"unknown"`이라고 적으세요. 그 값은 바꾸지 않고 보고된 그대로 보입니다.
- 모르는 키나 다른 `format` 판은 거부합니다. 파일을 고칠 때마다 `revision`을 올리세요.

**거부할 때.** 지정한 매핑은 오류 없이 변환돼야 합니다. 하나여야 할 값이 여럿이거나, 파서의 꼴에 맞지 않거나, 필드가 빠졌거나,
줄이나 열이 잘못됐으면 **아무것도 저장하지 않습니다**(종료 코드 1, 미리보기도 1). 어느 컴포넌트에도 맞지 않은 규칙도 거부합니다.
`--allow-unmatched-rules`를 주면 받아들입니다. 매핑 파일이 잘못됐거나 없는 프리셋이면 CBOM을 변환하기 전에 멈춥니다(종료 코드 2).
모르는 옵션도 종료 코드 2로 멈추므로, 플래그를 잘못 적어도 스냅샷을 쓰는 쪽으로 넘어가지 않습니다.

**크기 상한.** CBOM은 32 MiB, 매핑 파일은 256 KiB까지입니다. 이보다 크면 끝까지 읽지 않고 멈춥니다. CBOM이 넘으면 종료 코드 1,
매핑 파일이 넘으면 다른 잘못된 매핑과 같이 종료 코드 2입니다. 어느 쪽이든 아무것도 저장하지 않습니다.

```bash
# 먼저 보고, 그다음 저장
pqcota-cbom-ingest cbom.json --source-evidence --preset cdxgen-dotnet-sourcelocation --dry-run
pqcota-cbom-ingest cbom.json web-01 --source-evidence --preset cdxgen-dotnet-sourcelocation
```

`env PQCOTA_DSN`이 있으면 Postgres에 저장합니다. 없으면 메모리에만 두고, 명령이 끝나면 사라집니다. 어느 쪽인지 출력에 나옵니다.

## ③ 조회: 쌓인 것을 읽기 전용으로 읽기

핵심 구분은 **파일 대조(휘발성, 로컬)와 중앙 저장소 조회(영속, 별도 프로세스)**입니다.

### `pqcota-discover-view`

```
pqcota-discover-view <results-dir> [nodes.json] [topology-out.dot]
```

| 인자 | 하는 일 |
|---|---|
| `<results-dir>` | 가져온 `CollectionResult` JSON 파일을 그 자리에서 대조합니다 |
| `[nodes.json]` | 관측된 IP를 노드 이름에 대응시킵니다(`10.0.0.9` → `node-c`) |
| `[topology-out.dot]` | 통신 토폴로지를 DOT으로 씁니다(색 = 등급) |

발견한 자산(OpenSSL, JCA)과 관측된 통신 연결 간선마다의 등급을 출력합니다. **저장소를 쓰지 않습니다.** 휘발성 뷰입니다.

### `pqcota-inventory`

```
pqcota-inventory [-history <node>] [-snapshot <id>] [-diff <past-id>,<latest-id>]
pqcota-inventory -topology <out.dot | ->
pqcota-inventory -observations <node> | -observation <seq>
pqcota-inventory -source-result <hash-rule>:<hash> -out <file> [-part result|cbom|raw]
pqcota-inventory -cbom <node>[@<snapshot-id>] -out <file>
pqcota-inventory -cbom <target> [-cbom <target> …] -out-dir <new-directory>
pqcota-inventory -init-schema
```

인자 없이 실행하면 **모든 노드의 최신 스냅샷 + 등급 집계**를 출력합니다. `▸` 시스템 헤더(엔드포인트와 프로필)와 `@` 앱 라벨(공유 `.so`는 여럿이 보입니다)이 붙습니다. `env PQCOTA_DSN`이 필요합니다(Postgres의 추가만 가능한 이력과 시스템 메타데이터를 읽습니다).

| 플래그 | 하는 일 |
|---|---|
| `-history <node>` | 그 노드의 스냅샷을 **오래된 것부터** 나열합니다: 순번, 적재 시각, 규칙 세트, 발견 항목과 연결 간선 수, 갭 |
| `-snapshot <id>` | **스냅샷 하나의 상세**: 자산 표 + 그 스냅샷의 **관측된 연결 간선**(누적 뷰는 합계만 출력하므로 여기서만 펼쳐집니다) |
| `-diff <past-id>,<latest-id>` | 두 스냅샷 사이의 **변경**: `added`, `removed`, `changed` |
| `-observations <node>` | 그 노드의 **관측 목록**: 적재 시각, 스냅샷, 원천 결과와 그 `collected_at` 범위, 적재 시도(아래) |
| `-observation <seq>` | 관측 하나의 **원천 결과**와 모든 **적재 시도**. 시도마다 결과별 서명 검증 사실(키는 지문만) |
| `-source-result <규칙>:<해시> -out <파일>` | 저장된 **원천 결과 하나**의 해시를 확인한 뒤 파일로 씁니다. `-part`로 결과 전체, 그 CBOM, 원시 수집 가운데 하나를 고릅니다(아래) |
| `-cbom <노드>[@<스냅샷 id>] -out <파일>` | 저장된 **스냅샷 하나를 CycloneDX 1.6 문서로** 씁니다. 노드의 현재 스냅샷이나 지정한 스냅샷입니다(아래) |
| `-cbom <대상> … -out-dir <디렉터리>` | 새 디렉터리에 **대상마다 문서 하나와 `manifest.json`을** 씁니다. 대상마다 `-cbom`을 되풀이합니다(아래) |
| `-topology <out.dot \| ->` | **관측한 토폴로지**를 DOT로 씁니다. 노드마다 현재 스냅샷을 읽고, 저장된 기록 하나에 선 하나입니다(아래) |
| `-init-schema` | 인벤토리 테이블을 만들고 끝납니다. 다른 옵션과 함께 쓰지 않습니다([데이터베이스 준비](#데이터베이스-준비)) |

**`-observations`와 `-observation`은 관측마다 어디서 왔는지 보여 줍니다**(v0.21.0부터). 목록은 관측마다 적재 시각(`loaded`, 관측한 때가 아니라 적재한 때), 스냅샷, 원천 결과 수, 그 결과들의 `collected_at` 범위(`collected`), 적재 시도 수, 앞 관측의 재처리인지를 냅니다. 관측 하나를 보면 원천 결과(수집기, `collected_at`, 해시 규칙과 해시)와 모든 적재 시도를 냅니다. 시도마다 결과별 서명 검증 사실과 키 지문을 함께 적습니다. v0.21.0 전에 적재한 관측은 출처 기록이 없다고 적습니다. 복원한 관측(아래)은 언제 복원했는지와 원래 이력에서의 번호를 적습니다. 그 적재 시도에는 `recorded before the restore`가 붙습니다. 시각과 서명 검증 사실을 보존본에서 옮겨 적었을 뿐 다시 검사하지 않았기 때문입니다.

**`-source-result`는 그 원천 결과 하나를 저장된 그대로 파일로 씁니다**(v0.22.0부터). 해시 규칙과 64자 해시를 `-observation`이 보여 준 그대로 주고, `-out`으로 파일을 줍니다.

| `-part` | 쓰는 것 |
|---|---|
| `result`(기본) | 결과 전체를 JSON으로. 봉투, CBOM, 원시 수집, 연결, 처음 받은 사본의 서명이 들어 있습니다 |
| `cbom` | CycloneDX 본문(`cbom_cyclonedx`)을 바이트 그대로. `pqcota-cbom-ingest <파일> <노드>`로 적재한 CBOM이면 그 파일과 같습니다 |
| `raw` | 원시 수집(`raw_capture`)을 바이트 그대로. 그 형식(`raw_format`)은 표준 오류에 적습니다 |

- **쓰기 전에 해시를 확인합니다.** 어느 `-part`든 저장된 결과 전체의 해시가 요청한 해시와 같아야 합니다. 다르면 아무것도 쓰지 않고 종료 상태 1로 끝납니다. 해시 규칙은 `pqcota-result-canonical/v2`와 `pqcota-result-canonical/v1`(v0.26.1 전에 저장한 원천 결과)을 확인하고, 모르는 규칙도 같은 방식으로 거부합니다.
- **인자가 잘못되면 접속하기 전에 종료 상태 2로 멈춥니다.** 참조가 `<해시 규칙>:<64자 해시>` 꼴이 아니거나, `-out`이 없거나, 모르는 `-part`이거나, `-source-result` 없이 `-part`나 `-out`을 주거나, 다른 조회 옵션과 함께 쓴 경우입니다. 파일은 쓰지 않습니다.
- **서명은 처음 받은 사본의 것입니다.** 다시 적재한 결과는 다른 서명으로 올 수 있습니다. 그 서명들과 검증 여부는 적재 시도마다 기록돼 있고(`-observation`), 꺼낸 파일이 그것을 대신하지 않습니다. 해시는 서명을 덮지 않으므로, 이 확인으로 저장된 서명이 그대로인지까지는 알 수 없습니다.
- `result` 파일은 받은 바이트 그대로가 아닙니다. 저장소가 결과를 JSON으로 두기 때문에 키 순서와 공백이 다릅니다. 같은 것은 결과이고, 그래서 해시도 같습니다.
- 고른 부분이 비어 있으면(연결만 있는 수집에는 CBOM이 없습니다) 아무것도 쓰지 않고 종료 상태 1로 끝납니다. 있는 파일은 덮어쓰지 않고, 바이트를 터미널에 찍지 않습니다.
- 표준 오류에는 노드, 수집기(적히지 않았으면 그렇다고), 결과에 적힌 시각, 처음 저장한 시각, 쓴 크기와 SHA-256을 적습니다.
- v0.21.0 전에 적재한 결과는 남아 있지 않고, `pqcota-prune`은 지우는 관측의 원천 결과를 함께 지웁니다. 그런 결과는 없다고 답합니다.
- `pqcota-cbom-ingest --source-evidence`로 보관한 CBOM은 원천 결과가 아닙니다. 그것은 `pqcota-source-evidence --input`으로 꺼냅니다.

**`-cbom`은 저장된 스냅샷 하나를 CycloneDX 1.6 문서로 씁니다**(v0.23.0부터). pqcota 밖의 도구에 넘기는 용도입니다. 노드만 주면 그 노드의 현재 스냅샷이고, `<노드>@<스냅샷 id>`(id는 `-history`가 보여 주는 그대로)로 주면 그 스냅샷입니다. `-out`으로 파일을 줍니다. 문서 하나는 노드 하나의 스냅샷 하나입니다. 노드마다 스냅샷을 저장한 시각이 다른데 문서의 시각은 하나뿐이라 여러 노드를 묶지 않습니다.

| 스냅샷에 있는 것 | 문서에 들어가는 것 |
|---|---|
| OpenSSL·JCA·CNG 발견 항목 | `library` 컴포넌트. 판은 관측한 경우에만 넣고, OpenSSL 경로는 `evidence.occurrences`에도 넣습니다 |
| 발견 항목의 앱 키 | 그 라이브러리를 `dependsOn`하는 `application` 컴포넌트. 프로세스가 아니라 앱 키를 나타냅니다. 프로세스 여럿이 한 키를 쓸 수 있습니다 |
| CNG가 열거한 알고리즘 | CNG가 부른 이름 그대로의 `cryptographic-asset` 컴포넌트. 그것을 열거한 라이브러리마다 하나씩 두고, 그 라이브러리가 `provides`합니다. CNG 종류는 속성으로 남기고, `primitive`는 종류만으로 정해질 때만 넣습니다(`cipher`·`rng`에는 넣지 않습니다) |
| 관측한 통신 기록(v0.24.0부터) | `assetType: protocol`인 `cryptographic-asset` 컴포넌트. `protocolProperties.type`은 `tls`, `ssh`, QUIC이면 `other`(프로토콜은 속성으로 남깁니다), 모르면 `unknown`이고, cipher는 cipher suite로 넣습니다. 협상 그룹, 양자내성 등급, 역할, 상대, 포트, 관측 수, 처음·마지막으로 본 시각은 `pqcota:` 속성입니다. 그 소켓을 쥔 앱이 이 기록을 `dependsOn`합니다 |
| JCA 발견 항목의 JDK 판과 프로바이더 판(v0.29.0부터) | 그 `library` 컴포넌트의 `pqcota:` 속성. 화면과 같은 요약 `pqcota:jca.jdk_vendor`·`pqcota:jca.jdk_version`, 모든 변형의 프로바이더 구조가 같으면 `pqcota:jca.providers`(JSON), 다르면 사유를 적은 `pqcota:jca.providers_summary`, 변형마다 기존 `pqcota:jca.instance` 옆에 `pqcota:jca.instance.detail`(JSON: 두 JDK 출처, 그 불일치, 프로바이더)입니다. 옛 수집기의 발견 항목에는 새 속성이 없습니다 |
| 준비도·FIPS·조치 판정, 탐지 방법, 근거 강도 | `pqcota:` 속성에만 넣고 표준 필드로 옮기지 않습니다 |
| 노드, 스냅샷 id, 규칙 세트, 내용 지문(v1, v0.29.0부터 v2도), 완전성, 스코프에서 뺀 자산 수 | `metadata`의 `pqcota:` 속성 |
| 이 스냅샷의 관측마다, 그리고 그 원천 결과 | `metadata`의 `pqcota:observation`과 `pqcota:source_result`. 원천 결과마다 원래 관측 시각을 적고, v0.21.0 전에 적재한 관측은 출처 기록이 없다고 적습니다 |

- **관계는 수집기가 직접 관측한 것만 만듭니다.** 앱 키가 같다는 것만으로 알고리즘 사용 관계를 만들지 않고, 통신 기록을 라이브러리와 잇지 않습니다. OpenSSL과 JCA의 알고리즘은 내보내지 않습니다. 인벤토리가 라이브러리마다 알고리즘을 두지 않기 때문입니다.
- **통신 기록은 연결이 아니라 노드 하나의 기록입니다.** 문서에는 이 노드의 기록만 들어갑니다. 기록을 관측한 노드는 늘 이 노드이고, 역할은 이 노드가 연결을 열었는지 받았는지를 나타냅니다. 같은 연결을 두 노드가 모두 보면 노드마다 자기 문서에 기록이 하나씩 있으므로, 클라이언트 기록과 서버 기록을 더한 값은 연결 수가 아닙니다. 앱을 알아낸 연결과 알아내지 못한 연결이 섞이면 같은 통신도 기록이 여럿으로 나뉩니다. 역할과 포트는 저장된 그대로 따로 둡니다. 옛 기록은 역할 없이 포트만 있을 수 있습니다. 기록되지 않은 값(포트, cipher, 협상 그룹, 시각, 앱)은 넣지 않고, 앱이 없는 기록에는 알아내지 못했다고 적습니다. 프로토콜 판은 관측하지 않으므로 넣지 않습니다.
- **시각을 섞지 않습니다.** `metadata.timestamp`는 내보낸 시각입니다. 스냅샷을 저장한 시각(적재 시각)과 원천 결과마다의 관측 시각은 따로 적습니다.
- **내보내지 않은 것은 셉니다.** 런타임을 알아내지 못한 발견 항목(컴포넌트 이름이 남지 않습니다. 원천 결과는 `-source-result`로 꺼냅니다)은 싣지 않고 `metadata`에 수를 적습니다. 실은 통신 기록의 수도 함께 적습니다. 스코프 정책으로 뺀 자산은 제외가 부재가 아니라는 설명과 함께 셉니다.
- 노드나 스냅샷이 없거나, 다른 노드의 스냅샷이거나, 파일이 이미 있으면 아무것도 쓰지 않고 종료 상태 1로 끝납니다. 대상의 모양이 틀렸거나, `-out`이 없거나, `-part`나 다른 조회 옵션과 함께 쓰면 접속하기 전에 종료 상태 2로 멈춥니다.
- 표준 오류에는 노드, 스냅샷과 고른 방식, 그 적재 시각, 관측 수, 내보낸 것과 센 것, 파일의 크기와 SHA-256을 적습니다. 쓰기 전에 받은 CBOM과 같은 검사로 문서를 확인합니다.

**`-out-dir`은 여러 대상을 한 번에 내보냅니다**(v0.25.0부터, Linux만). 대상마다 `-cbom`을 되풀이합니다. 예를 들면 `-cbom web-01 -cbom db-01@<스냅샷 id> -out-dir export`입니다. 노드 ID에 쉼표가 들어갈 수 있으므로 `-cbom` 하나는 늘 대상 하나입니다. 디렉터리는 아직 없어야 합니다.

- **대상마다 문서 하나와 `manifest.json`을 씁니다.** 각 문서는 같은 때 그 대상을 `-out`으로 쓴 것과 바이트까지 같습니다. 파일 이름은 노드 이름을 파일 이름에 쓸 수 있게 바꾼 앞부분에 대상의 해시 12자를 붙입니다(`web-01-24af8593ab98.cdx.json`). 그래서 대소문자나 파일 이름에 못 쓰는 글자만 다른 노드도 서로 다른 파일이 됩니다. 쓰기 전에 이름이 겹치는지 확인합니다.
- **목록 파일**에는 준 순서대로 대상마다 노드, 스냅샷을 고른 방식(`current`·`named`), 스냅샷 ID와 저장 시각, 파일 이름과 SHA-256, 컴포넌트 수와 통신 기록 수를 적습니다. 문서들이 서로 다른 시각에 저장된 스냅샷이라는 것과, 서로 다른 문서의 클라이언트 기록과 서버 기록을 짝짓거나 더하지 않는다는 것도 적습니다.
- **대상마다 스냅샷은 한 번 고릅니다.** 내보내는 동안 적재가 들어와도 문서와 목록이 가리키는 스냅샷은 바뀌지 않습니다.
- **디렉터리가 나타나기 전에는 전부 아니면 아무것도 아닙니다.** 모든 대상을 먼저 읽고 문서를 다 만듭니다. 대상 하나라도 실패하면 아무것도 쓰지 않고 종료 상태 1로 끝납니다. 파일은 목적지 옆의 임시 디렉터리 `.pqcota-cbom-…`에 쓰고, 있는 디렉터리를 바꾸지 않는 rename으로 제자리에 옮깁니다. 그 사이 목적지가 생겼거나 파일 시스템이 그런 rename을 하지 못하면 아무것도 쓰지 않고 종료 상태 1입니다. 그 전에 죽은 실행의 임시 디렉터리는 남고, 자동으로 지우지 않습니다. 다른 실행의 것일 수 있기 때문입니다.
- **디렉터리가 나타나면 그것은 완성본입니다.** 그 뒤 디스크에 반영됐는지 확인하는 데 실패하면 디렉터리는 그대로 두고 종료 상태 1로 끝납니다. 표준 오류에는 출력은 완성됐지만 지속성을 확인하지 못했다고 적고, 성공 줄은 내지 않습니다. 옮긴 직후에 죽은 실행도 성공 줄 없이 완성된 디렉터리를 남기므로, 성공 여부는 종료 상태로 판단합니다.
- `-cbom` 여럿에 `-out`, `-out`과 `-out-dir`을 함께, 같은 대상 두 번, 다른 시스템에서의 `-out-dir`은 접속하기 전에 종료 상태 2로 멈춥니다. 디렉터리는 `0700`, 파일은 `0600`입니다.

조회는 테이블을 만들지 않습니다. 테이블이 없으면 `-init-schema`를 안내하고 종료 상태 1로 멈추며, 읽기 권한만 있는 계정으로도 실행됩니다.

**`-diff`의 방향 규약: 첫 번째 인자 = 과거, 두 번째 = 최신**입니다(`added` = 두 번째에만 있음, `removed` = 첫 번째에만 있음). 시간 순서를 거꾸로 주면 방향이 반대로 읽히므로 **거꾸로 주면 경고합니다.** 발견 항목 id는 (노드, 이름, 런타임, fork, OpenSSL은 입력에 있으면 라이브러리 경로까지)의 해시입니다. 그래서 **버전이 바뀌어도 같은 자산의 `changed`로 잡히고**, 한 노드에 파일 이름이 같은 설치본이 둘이면 자산 둘로 남습니다. 규칙 세트가 다르면 파생 값의 차이가 재계산의 결과일 수 있다고 경고합니다.

**JCA 줄은 JDK 판과 프로바이더 판을 보입니다**(v0.29.0, 수집기 0.2.0부터). `jdk="…"`와 `vendor="…"`는 finding의 요약이고, `provider_versions=`는 프로바이더마다의 판을 등록 순서로 보입니다. 요약은 **모든 변형에서 값을 확인했고 같을 때만** 값 하나입니다. 그 밖에는 사유를 이 순서로 보입니다: `varies (N variants)`(변형끼리 값이 다르다), `sources disagree in M of N variants`(한 변형 안에서 실행 중 JVM과 `<java home>/release`의 판이 다르다. 어느 쪽도 고르지 않는다), `not observed in U of N variants`(그 값을 모르는 변형이 있다). 다른 변형의 값을 모르면, 아는 값을 finding 전체의 값으로 적지 않습니다. 변형마다 자기 `jdk=`가 따로 보이고, 두 출처가 다르면 둘 다 보입니다. 공급자 문자열이 두 출처에서 다른 것은 불일치로 세지 않고 `<실행 중 JVM> (release file: <release>)`로 보입니다. 판을 관측하지 못한 프로바이더(정적 폴백)는 `unknown`으로 보입니다. 옛 수집기의 결과에는 이 값이 없고, 그 줄은 바뀌지 않습니다.

**스냅샷은 변경 시점에만 쌓입니다.** 같은 상태를 다시 관측하면 새 스냅샷을 만들지 않고 **관측 기록**(가벼움)만 남기므로, `-history`의 `obs`와 `observed` 열이 "그 상태를 몇 번, 언제까지 다시 확인했는가"를 보여 줍니다. 그래서 무거운 저장은 **변경 횟수만큼만** 늘고, "매번 스캔했다"는 증거는 남습니다.

**연결 간선은 관측한 노드에서 본 방향으로 그립니다**(v0.18.0부터). `web-01 → 10.0.0.9:443`는 `web-01`이 연 연결, `web-02 ← 10.0.0.1 (on :443)`는 `web-02`가 받은 연결, `↔ … (role not confirmed)`는 netcap이 역할을 확인하지 못한 연결입니다. 같은 연결을 두 노드가 관측하면 각자 자기 기록을 가지므로, 합계에 `by role: client side … · server side … · role not confirmed …` 줄이 붙고 양쪽을 더해 연결 수로 세지 않습니다. 이 줄은 서버 쪽이나 역할 미확인 기록이 있을 때만 나옵니다. `-snapshot`은 간선 아래에 같은 스냅샷에서 그 간선과 같은 앱 키로 관측된 라이브러리를 보여 줍니다(`same app key in this snapshot: libssl.so.3 3.0.13`). 그 연결이 그 라이브러리를 썼다는 근거는 아닙니다. 앱 키(실행 파일 경로, systemd 유닛)는 여러 프로세스가 함께 가질 수 있으므로, 연결을 처리한 프로세스가 그 라이브러리를 올렸다는 것도 보여 주지 않습니다. 사람이 선언한 앱은 클라이언트 기록에만 덧씌웁니다.

**최신 스냅샷은 맨 아래 행이 아니라 마지막으로 적재한 상태입니다.** 전에 본 상태가 다시 오면 그때의 스냅샷을 다시 쓰므로, 내용이 A → B → A로 바뀌면 스냅샷은 A와 B 둘이고 노드는 A 상태입니다. 노드의 최신 스냅샷은 가장 최근 관측 기록이 가리키는 스냅샷입니다. 인자 없는 조회, 적재 요약, 전환물 생성의 변경 전 기록이 모두 이것을 읽습니다. `-history`는 그 행에 `← current (last ingested)`를 붙입니다. 관측 기록 없이 쓴 이력이면 가장 나중 스냅샷을 씁니다.

**`-topology`는 저장된 것을 그대로 그립니다**(v0.20.0부터). 노드마다 현재 스냅샷을 읽어 Graphviz DOT로 씁니다. 그림은 예를 들어 `dot -Tsvg topology.dot -o topology.svg`로 만듭니다.

- **선 하나는 저장된 기록 하나입니다.** 같은 연결을 두 노드가 관측하면 선이 둘입니다. 클라이언트 노드의 기록은 그 노드의 앱에서 상대로, 서버 노드의 기록은 상대에서 그 노드의 앱으로 그립니다. 선마다 관측한 노드, 역할, 그 기록의 횟수(`×3`)를 적고, 횟수는 더하지 않습니다. 역할을 확인하지 못한 기록은 화살표 없는 점선입니다.
- **선 끝의 앱은 관측한 노드의 것입니다.** 기록은 관측한 쪽의 앱만 알므로, 반대쪽 끝은 상대 노드나 주소입니다.
- **상대는 IP가 등록 엔드포인트(`pqcota-hosts`) 하나에만 속할 때만 노드로 잇습니다.** 미등록 주소와 여러 등록 노드가 함께 쓰는 주소는 메모 상자로 그리고 어느 쪽인지 적습니다. 등록 IP는 SSH로 닿는 주소라, 노드의 다른 주소로 오간 연결도 주소로 나옵니다.
- **라이브러리는 앱에 점선으로 붙습니다.** 같은 노드의 같은 스냅샷에서 비어 있지 않은 앱 키가 같을 때입니다. 그 연결이 그 라이브러리를 썼다는 근거는 아닙니다.
- **노드마다 자기 시각을 적습니다.** 현재 스냅샷을 마지막으로 적재한 시각(UTC)이고, 적재 기록이 없는 옛 이력이면 스냅샷을 만든 시각입니다. 적재 시각은 관측 시각이 아닙니다. 같은 결과를 다시 적재하면 바뀝니다. 노드마다 적재한 때가 다르므로, 그림은 한 순간의 상태가 아닙니다.

`-`를 주면 DOT는 표준 출력으로, 요약 한 줄은 표준 오류로 나갑니다. 경로를 주면 요약이 표준 출력으로 나갑니다. `-topology`는 다른 조회 옵션과 함께 쓰지 않습니다.

### `pqcota-source-evidence`

```
pqcota-source-evidence [--limit N] [--json]
pqcota-source-evidence --id <interpretation-id> [--json]
pqcota-source-evidence --input <sha256> --out <file>
pqcota-source-evidence --map <sha256> --out <file>
pqcota-source-evidence --presets [--json]
```

`pqcota-cbom-ingest --source-evidence`가 저장한 소스 근거를 읽습니다. 읽기만 하고 테이블을 만들지 않으므로 `SELECT` 권한만 있는
계정으로도 됩니다. `--presets`를 빼면 `env PQCOTA_DSN`이 필요합니다.

| 플래그 | 하는 일 |
|---|---|
| (없음) | 저장한 변환 결과를 최근 것부터 보여 줍니다. CycloneDX 판, CBOM이 밝힌 도구, 쓴 매핑, 항목·위치 수, 받은 횟수, 사용자가 지정한 대상 노드가 나옵니다. 받은 횟수는 변환 결과마다 최근 100건까지 셉니다. 그보다 많으면 「100번 넘게」로 적고, 대상 노드도 최근 100건에서 모은 것입니다 |
| `--id <id>` | 변환 결과 하나의 최근 수신 기록 100건과 항목, 보고 위치를 보여 줍니다. 그보다 오래된 수신 기록이 있으면 그렇다고 알립니다(`--json`에서는 `receiptsTruncated: true`). 같은 위치가 여러 번 보고되면 한 줄로 보이고, 원본 포인터는 그 아래에 모두 나옵니다 |
| `--input <sha256> --out <file>` | 받은 그대로의 CBOM을 새 파일로 씁니다. 해시를 먼저 확인하고, 있는 파일은 덮어쓰지 않으며, 터미널에는 찍지 않습니다 |
| `--map <sha256> --out <file>` | 변환에 쓴 매핑 파일을 같은 방식으로 씁니다 |
| `--presets` | 내장 매핑과 그 매핑을 확인한 출력을 보여 줍니다 |
| `--json` | `format: "pqcota-source-evidence/v1"`, `kind`는 `"interpretations"`, `"interpretation"`, `"presets"` 가운데 하나입니다. 상세는 위치를 묶지 않은 그대로 내고, 화면에서 묶은 방식은 `displayGroups`로 따로 알려 줍니다 |

경로, 기호, 문맥은 CBOM에서 온 값입니다. 제어 문자를 이스케이프해 글자로만 보이고, 무엇을 열거나 실행하지 않습니다. 다른
조직(`PQCOTA_ORG`)의 근거는 보이지 않습니다.

## ④ 보존 정책: 오래된 변경 시점 잘라내기

### `pqcota-prune`

```
pqcota-prune [-older-than 90d] [-keep-last N] [-apply]
```

| 플래그 | 하는 일 |
|---|---|
| `-older-than <duration>` | 이보다 오래된 변경 시점을 잘라냅니다(예: `90d`, `720h`) |
| `-keep-last <N>` | 노드마다 가장 최근 변경 시점 N개를 남깁니다 |
| `-apply` | 실제로 삭제합니다. **없으면 계획만 보여 줍니다**(기본이 드라이런) |

**정리는 지우는 관측의 출처도 함께 지웁니다**(v0.21.0부터). 원천 결과와의 연결, 적재 시도, 그리고 다른 곳에서 참조하지 않는 원천 결과입니다. 남는 관측이 지운 관측의 재처리라고 표시돼 있었으면 그 표시가 없어집니다. 같은 결과의 재적재는 그 관측이 보존돼 있는 동안만 알아봅니다. 정리한 관측의 결과를 다시 적재하면 새 관측이 생깁니다.

**노드의 이력을 보존본에서 복원할 수 있습니다**(v0.28.0부터). 명령이 아니라 이관 도구가 쓰는 프로그래밍 인터페이스입니다. `pkg/inventory/history`의 `history.ObservationRestorer`입니다. 관측마다 원래의 키, 시각, 원천 결과, 스냅샷, 적재 시도를 그대로 다시 씁니다. 노드마다 원래 순서대로 씁니다. 보존본 안의 값이 서로 맞는지 봅니다. 결과마다의 해시, 관측 키, 스냅샷의 내용 지문, 재처리 표시입니다. **보존본이 진짜라는 증명은 아닙니다.** 해시까지 함께 바꾼 보존본은 통과하고, 적재 시도의 서명 검증 사실도 적힌 그대로 옮깁니다. 믿을 수 있는 보존본만 복원하세요. 보통 적재로 쌓은 관측이 있는 노드에는 복원하지 않습니다. 복원한 노드에 보통 적재가 한 번이라도 있으면 그 뒤로는 새 관측을 복원하지 않습니다. 이미 복원한 관측을 다시 보내면 아무것도 바뀌지 않습니다. 적재 시각이 그 노드의 정리 경계와 같거나 앞서는 관측은 따로 허용해야 복원합니다. 그렇게 복원한 관측에는 `older than a pruning cut`이 붙고, 다음 정리 때 다시 지워질 수 있습니다.

**v0.29.0부터 복원은 스냅샷마다 저장된 v2 지문도 함께 받습니다**(`RestoreInput.ContentHashV2`). 이관 도구는 보존본에서 `StoredFingerprints`(`history.SnapshotFingerprints`)로 그 값을 읽습니다. v0.29.0 전에 저장된 스냅샷은 빈 값이고, 복원은 받은 그대로 씁니다. 같은 내용의 스냅샷으로 거절하는 것은 원래 저장소가 접었을 경우뿐입니다. 기록에 v2가 있으면 v2로, 없으면 v1으로 가릅니다. 그래서 v1이 같고 v2가 다른 스냅샷 둘은 따로 복원되고, 업그레이드 전에 저장된 스냅샷과 업그레이드 뒤 첫 적재가 같은 내용으로 저장한 스냅샷도 따로 복원됩니다. v0.28.0용으로 만든 도구가 이 칸을 비워 두어도 복원은 됩니다. 그때 스냅샷은 v2 없이 남고, 내용마다 다음 적재가 스냅샷을 하나 더합니다.

**정리가 복원한 관측을 지워도 복원 기록은 남습니다.** 관측과 그 연결, 적재 시도, 스냅샷은 다른 관측처럼 지웁니다. 무엇을 언제 원래 이력의 몇 번에서 복원했는지는 감사 기록으로 남깁니다. 그 관측은 다시 복원할 수 없습니다. 복원 뒤 보통 적재의 기록을 정리가 지우게 되면, 지우기 전에 그 노드를 복원이 닫힌 노드로 표시합니다. 기록이 지워져도 복원이 다시 열리지 않습니다.

두 축을 모두 주면 판정은 **보수적**입니다(둘 다 버려도 된다고 할 때만 버립니다). 정책이 하나도 없으면 거부합니다.

불변 조건이 셋 있습니다. **최신은 건드리지 않고**(노드마다 최신 스냅샷, 곧 마지막으로 적재한 상태와 가장 나중 변경 시점은 어떤 정책으로도 삭제되지 않습니다. 인벤토리 뷰와 전환물 생성의 변경 전 기록이 최신 스냅샷을 기준으로 삼습니다), **수정하지 않고**(남은 스냅샷은 바이트 단위로 그대로입니다), **잘라낸 사실을 기록합니다**(`-history`가 `⌫` 줄로 알립니다. 없으면 이력의 빈 구간이 "관측하지 못함"으로 읽힙니다). 조회 명령과는 **일부러 분리했습니다.** 읽기 도구가 파괴적인 동작까지 하면 실수 한 번에 이력이 지워집니다.

## ⑤ 메타데이터 · 선언 가져오기

엔드포인트는 `pqcota-hosts --dsn`(pqcota-discovery)이 채우고, 프로필과 선언은 아래 두 명령이 채웁니다. → [수집기와 접근 준비 명령 지도](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/cmd/README.ko.md#pqcota-hosts)

### `pqcota-profile`

```
pqcota-profile [--dsn <postgres>] <profiles.csv>
```

| 인자 · 옵션 | 하는 일 |
|---|---|
| `<profiles.csv>` | 시스템 프로필(`display_name`, `environment`, `role`, `owner`, `location`, `labels`)입니다. 원천은 CMDB입니다 |
| `--dsn <postgres>` | 주면 `PQCOTA_ORG`가 가리키는 조직(설정하지 않았으면 기본 조직)으로 인벤토리에 upsert합니다. 없으면 파싱 결과만 보여 줍니다 |

식별과 분리해 둔 **사람을 위한 메타데이터**입니다. 뷰의 `▸` 헤더를 채웁니다.

### `pqcota-declare`

```
pqcota-declare [--out <dir>] <declaration.csv>
```

| 인자 · 옵션 | 하는 일 |
|---|---|
| `<declaration.csv>` | 사용자가 선언한 인벤토리(`node_id`, `crypto_runtime`, `component`)입니다 |
| `--out <dir>` | `CollectionResult` JSON의 출력 디렉터리입니다(기본값 `declared-results`) |

**관측이 아닙니다.** `detection_method`는 비워서 나갑니다. 만들어 낸 JSON을 `pqcota-ingest <dir>`(①)로 적재하면 대조의 기준선이 됩니다.

## 무엇을 언제 쓰나
- 가져온 결과 파일을 **한 번 대조해 그 자리에서 보려면** → **`pqcota-discover-view`**(저장소 불필요, 휘발성).
- **여러 노드가 시간에 걸쳐 쌓은 누적 인벤토리를 중앙에서 조회하려면**(엔드포인트, 프로필, 앱 라벨 포함) → **`pqcota-inventory`**(Postgres).
- **외부 CBOM을 실행 중인 것과 떼어 검토할 소스 위치로 두려면** → **`pqcota-cbom-ingest --source-evidence`**, 읽을 때는 **`pqcota-source-evidence`**.

> 로직은 `pkg/inventory/`에 있고(적재 어댑터 `ingest`, 뷰 렌더링, `RenderStore`, 시스템 메타데이터 `MetaStore`, hosts 파서), 정규화와 이력 저장소도 거기에 포함됩니다. 이 명령들은 그것을 조립하는 얇은 진입점입니다.
