English · [한국어](README.ko.md)

# cmd/: the inventory entry points

The CLIs (Go binaries) of the inventory stage. They **load into the center** what the collectors observed, and **read back**, read-only, what has accumulated. They are sorted into five categories.

**Every command prints its version with `--version` (or `-version`) given alone**, for example `pqcota-ingest v0.29.0 (go1.26.12 linux/amd64)`, and does nothing else. A build that is not a release says `not a release build`. The source commit is in the release manifest, not in this line. Given together with other arguments, `--version` is read like any other argument.

## Setting up the database

Create the tables **once, before anything else uses the database, and again after every upgrade**:

```bash
PQCOTA_DSN='postgres://pqcota_schema@db.example:5432/pqcota' pqcota-inventory -init-schema
PQCOTA_DSN='postgres://pqcota_schema@db.example:5432/pqcota' pqcota-records -init-schema
```

- `pqcota-inventory -init-schema` creates the inventory tables (history, machine metadata, source evidence). [`pqcota-records -init-schema`](https://github.com/randyinthedev-hash/pqcota-provisioning/blob/main/cmd/README.md#pqcota-records) creates the provisioning-record table.
- Each runs in **one transaction**. If any step fails, nothing is changed and it exits with status 1. The last line, `schema ready: …`, is printed only after everything was created and checked.
- If the connection is lost while the change is being committed, it cannot tell whether the change was made. It says so and exits with status 1. Restore the connection and run it again; running it again is safe.
- Running it again leaves existing tables and data as they are and adds what a newer version needs.
- **Run it again after upgrading to v0.28.0.** That version adds two tables for history restore (`pqcota_observation_restores`, `pqcota_restore_closures`); until they exist, the query and writing commands stop and ask for `-init-schema`. From v0.28.0, `pqcota-inventory -init-schema` covers 17 tables in all; on an empty database it reports `schema ready: 17 created, 0 already present`.
- **Run it again after upgrading to v0.29.0.** That version adds a column to the snapshot table (`content_hash_v2`, the version-2 content fingerprint); until it exists, the query commands stop and ask for `-init-schema`. The number of tables stays 17.
- It does not read `PQCOTA_AUTO_DDL`. Without `PQCOTA_DSN`, or together with a query option or an argument, it refuses with status 2 and does not connect.

**The query commands never create tables** (`pqcota-inventory`, `pqcota-source-evidence`, `pqcota-records`). If a table or a column is missing, they stop and ask you to run `-init-schema`. If the account lacks a privilege, they name it and do not suggest initializing.

**Three roles** keep the privileges apart. The names are examples.

| Role | Privileges | Runs |
|---|---|---|
| `pqcota_schema` | `USAGE` and `CREATE` on the schema. It becomes the owner of the tables | `-init-schema` |
| `pqcota_write` | `USAGE` on the schema; `SELECT`, `INSERT`, `UPDATE`, `DELETE` on the tables; `USAGE` on the sequences | the loading and recording commands (`pqcota-ingest`, `pqcota-cbom-ingest`, `pqcota-prune`, `pqcota-hosts`, `pqcota-profile`, `pqcota-provision`), with `PQCOTA_AUTO_DDL=0` |
| `pqcota_read` | `USAGE` on the schema; `SELECT` on the tables | the query commands, `pqcota-approve` |

Set `PQCOTA_AUTO_DDL=0` for `pqcota_write`. Without it, the writing commands run the schema statements themselves each time they open the store, and only the owner of the tables may do that.

Privileges are granted twice. `GRANT … ON ALL TABLES` covers the tables that exist now; `ALTER DEFAULT PRIVILEGES` covers the tables that role creates later. A database that already has tables needs the first; the second alone grants nothing on them.

```sql
GRANT USAGE, CREATE ON SCHEMA public TO pqcota_schema;
GRANT USAGE ON SCHEMA public TO pqcota_write, pqcota_read;
-- the tables and sequences that exist now (after initializing, and when moving an existing installation)
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO pqcota_write;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO pqcota_write;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO pqcota_read;
-- the tables and sequences pqcota_schema creates from now on
ALTER DEFAULT PRIVILEGES FOR ROLE pqcota_schema IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO pqcota_write;
ALTER DEFAULT PRIVILEGES FOR ROLE pqcota_schema IN SCHEMA public GRANT USAGE ON SEQUENCES TO pqcota_write;
ALTER DEFAULT PRIVILEGES FOR ROLE pqcota_schema IN SCHEMA public GRANT SELECT ON TABLES TO pqcota_read;
```

**A database that already has pqcota tables.** Only the owner of a table may change it, so `-init-schema` run by a new role fails with `must be owner of table …`, even with `CREATE` on the schema. Nothing is changed. Choose one:

- **Initialize as the current owner.** Use the role that created the tables as the schema role. This works only if one role owns them all.
- **Move the ownership to the schema role.** The owner of each table (or a superuser) runs `ALTER TABLE <table> OWNER TO pqcota_schema`; the one who runs it must be a member of `pqcota_schema`. The sequences and indexes of a table move with it. `REASSIGN OWNED BY <old role> TO pqcota_schema` moves everything that role owns in the database, not only pqcota's tables, so use it only on a database used by pqcota alone.

To see who owns what: `SELECT tablename, tableowner FROM pg_tables WHERE tablename LIKE 'pqcota\_%';`. After moving, run the `GRANT … ON ALL …` lines above and `-init-schema` once.

## ① Loading: accumulate the retrieved results into the history

**`pqcota-ingest` reads from one directory** the `CollectionResult` JSON files the collectors produced, and loads them through the scope gate → normalization → the append-only history. This is what makes the data the query commands below read.

Gathering the files into that directory is **the user's** job. In the demo, Ansible runs the [collectors](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/cmd/README.md) on each node and retrieves the results to the controller.

### `pqcota-ingest`

```
pqcota-ingest [-scope-assets <csv>] <results-dir> [scope-master-file]
pqcota-ingest -verify-keys <results-dir>
```

| Argument · option | What it does |
|---|---|
| `<results-dir>` | reads every `*.json` (a single object) and `*.jsonl` (one line = one result). **The format is decided by the content, not the extension.** The jvm attach path emits several JVMs per node as JSONL. If even one input cannot be decoded, it **stops without loading.** If only half went in, a missing asset would be indistinguishable from an asset that does not exist |
| `[scope-master-file]` | the node registration gate. If not given, the gate is skipped |
| `-scope-assets <csv>` | asset scope: keeps only the assets to go on managing within the registered nodes (below) |
| `-verify-keys` | a check for moving to collector-bound keys or to a key file. It stores nothing and does not apply the registration gate. For each result it prints the collector ID, the node, whether it is signed, the fingerprint of the key that matched (with a key file, also the line) and the verdict. Exit status 1 if any result would be refused. Steps: [to the bound form](https://github.com/randyinthedev-hash/pqcota/blob/main/docs/environment-variables.md#moving-an-existing-deployment-to-the-bound-form), [to a key file](https://github.com/randyinthedev-hash/pqcota/blob/main/docs/environment-variables.md#moving-from-collector-bound-keys-to-a-key-file) |

| Environment variable | What it does |
|---|---|
| `PQCOTA_DSN` | the Postgres connection string ([format](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/cmd/README.md#pqcota-hosts)). If absent there is only an in-memory summary: nothing is persisted |
| `PQCOTA_VERIFY_KEY` | the keys that verify result signatures. `<collector-id>:<public key>` entries (comma separated) check each result only against the keys of the collector it names, and **a signature is then always required**. Bare public keys are the legacy form: any listed key passes for any collector, with a warning. A wrong value stops the command with status 2 before any result is read. The key pair is made by [`pqcota-keygen`](https://github.com/randyinthedev-hash/pqcota-common/blob/main/cmd/README.md#pqcota-keygen), and the matching private key is used **by the collector on the node**. [Details](https://github.com/randyinthedev-hash/pqcota/blob/main/docs/environment-variables.md#binding-keys-to-collector-ids) |
| `PQCOTA_VERIFY_KEY_FILE` | a key file that binds each key to nodes and collector IDs (`<node-id> <collector-ids> <public key>` per line). A result is checked only against the keys on its collector's line for the node it names, and its edges must leave that node. It is read once when the command starts. Cannot be set together with `PQCOTA_VERIFY_KEY`; a wrong file stops the command with status 2 before any result is read. The operator owns the file and this account only reads it; a warning is printed if this account can write it. [Details](https://github.com/randyinthedev-hash/pqcota/blob/main/docs/environment-variables.md#binding-keys-to-nodes) |
| `PQCOTA_REQUIRE_SIGNATURE` | if `1`, **loading does not start** when there is no key to verify with. If absent, verification is skipped but that count is reported separately as "signature unchecked". It is not put in the same place as a pass. With collector-bound keys a signature is required whatever this says |
| `PQCOTA_ORG` | the organization this load belongs to (lowercase, digits and hyphens, 2–64 characters). If absent it is bound to `default`. **Every command that opens the store has to see the same value**: if the reading side and the writing side differ, the data is there but you cannot see it |
| `PQCOTA_REQUIRE_ORG` | if `1`, the store cannot be opened without an organization. `default` cannot be used as a name either (it is reserved). For deployments where several organizations share one store: once mixed they cannot be separated again, so it is blocked **at the point of opening** |
| `PQCOTA_AUTO_DDL` | if `0`, the writing commands neither create nor change tables, and a missing table or column stops them with an error. It covers the history, metadata, source-evidence and provisioning-record tables. It prevents a new empty table from being created and written to when the connection points at the wrong place. The tables are created with [`-init-schema`](#setting-up-the-database) |

> **If `PQCOTA_DSN` is given but the store cannot be opened, it stops.** v0.1.x fell back to in-memory and carried on,
> and then the screen printed success while the data vanished with the process. Giving a DSN is a request for persistence.

**Loading the same results again does not make a new observation** (from v0.21.0). Every load stores each node's results as **source results**: their SHA-256 over the signed content (`pqcota-result-canonical/v2` from v0.26.1, `pqcota-result-canonical/v1` before; the signature itself is not part of it), the collector, the time in the result (`collected_at`) and the first copy received. Source results stored before v0.26.1 keep their v1 hash; loading the same result again returns that row. A node's results in one load are one observation; the same result appearing twice in the folder counts once. When the same set of results is loaded again under the same ruleset and asset scope, the existing observation is returned: the summary says `reused: N node(s)`, nothing new is stored, and the node's current snapshot does not move. Every load attempt is still recorded, with what was checked for each result: the signature received, whether and how it was verified, and the fingerprint of the key that matched (never the key). Loading the same results under another ruleset or asset scope makes a new observation marked as a reprocessing of the first. Going back to a ruleset or asset scope used before (X, then Y, then X again) also makes a new observation, so the node's current snapshot follows the conditions of the last load (from v0.27.0; up to v0.26.1 the last load returned the first X observation and the current snapshot stayed at Y). Resending an older set of results after a newer one still returns its observation and leaves the current snapshot where it is. `pqcota-inventory -observations` and `-observation` show them.

**Signatures come in two forms** (from v0.26.1). Collectors of v0.26.1 sign a form in which every field carries its length, and the signature starts with `ed25519-c2:`. A signature from an earlier collector starts with `ed25519:` and is still checked, but only when the result's signed bytes can be read back in one way only. A result that does not meet this is refused with the field named, for example `the v1 signed form of this result is ambiguous: envelope.machine.ips[0] is empty`. Collect it again with a v0.26.1 collector. A result from an unmodified collector is refused only when one of its values contains a character the old form cannot carry unambiguously:
- `>` in the node ID of a connection, or `@` in the node ID of its peer;
- `/` in the address, group, cipher or application kind of a connection;
- a line break, or a NUL character, in any field of a connection; a NUL character in the envelope, the format strings, the CBOM or the completeness note;
- `|` or a NUL character in a machine identity field, and `,` or an empty entry in its IP list;
- a timestamp that is not valid, or exactly 1970-01-01T00:00:00Z.

`-verify-keys` shows which form each result was signed in (`v2`, `v1`, `no`) and gives this reason in its verdict.

**A source result kept before v0.26.1 is reused only when it is the same result.** If a received result matches a kept row by its hash (the v2 hash, or the v1 hash of a row stored before v0.26.1), the stored copy and the received result are compared in the v2 form first. If they differ, nothing is written for that node, none of its results in this load. The other nodes are still loaded. After the node's changes are rolled back, a refusal entry of kind `source-conflict` is kept with the v2 hash and its rule. The command exits with status 1, and standard error names the node, the hash rule and hash, and when the stored copy was first kept. If the refusal entry could not be written, standard error says that as well.

The result of an unregistered node is refused and not stored; a **refusal entry** (node, collector, reason, content hash) is kept, in the database if one is configured.

> **How the current implementation builds a node's latest snapshot.** For each node that appears in one load, it makes the
> latest snapshot from the results in **that load only**. It does not carry over findings or edges from the node's earlier
> snapshot. A node that does not appear in the load keeps its latest snapshot.
>
> So if you load only some of a node's results (for example only the JVM result), the assets and connections you did not
> submit drop out of the latest view, and a comparison (`pqcota-inventory -diff`) can show them as `removed`. A layer that was
> not submitted is not always shown as a gap today, so **do not read this as evidence that an asset was removed or that a
> connection does not exist.** The earlier snapshots stay in the history and can still be read with `-snapshot`.
>
> To keep the latest view complete, put every result you want it to reflect for a node in the same load:
>
> ```
> # the results of several nodes (OpenSSL, JVM, network) gathered in one directory and loaded at once
> ls results/
> pay-app-jca.jsonl  pay-app-net.json  pay-app-openssl.json  web-gw-net.json  web-gw-openssl.json ...
> pqcota-ingest results/
> ```

### `pqcota-declare-attribution`

```bash
pqcota-declare-attribution [--out <dir>] <attribution.csv>   # CSV: node_id,dst,app_key
pqcota-ingest <dir>                                          # load into the declaration lane
```

Network observation can find the app only if **the socket is alive at the moment of capture**. A connection that attaches
and drops quickly (a batch job, a health check, cron, SSH) falls outside that window, so `app_key` stays empty. It is the
blank that shows as `@?` on the query screen. The operator fills that blank with this command.

| | |
|---|---|
| `node_id` | the observing host (the edge's src) |
| `dst` | the peer, exactly as printed on the edge: it appears in `pqcota-inventory -snapshot`. **Do not write the port separately**: the contract defines `dst_addr` as `"ip:port"` so it is already there, and writing it in two places lets one go wrong without any warning |
| `app_key` | the app that opened this edge |

**A sample you can run as it is** is in [examples/inventory](../examples/inventory/README.md#pqcota-declare-attribution-a-person-writes-the-app-for-an-edge-the-observation-could-not-attribute) ([attribution.csv](../examples/inventory/attribution.csv)).

> **It does not edit the observation.** The declaration accumulates in its own lane (`detection_method=UNSPECIFIED`),
> and combining happens **on the screen at query time**. It fills **only the blanks** without overwriting an app the observation
> already caught, and what was filled is shown as `@app(declared)` together with how many there are.
>
> There are two reasons to keep them apart in storage. The signature covers `app_key`, so editing it would differ from what the
> collector signed, and recomputing from the original would differ from the stored value.

### Asset scope (`-scope-assets`)

Registering a node does not make **everything observed inside it** a managed target. If the system's default libraries, or a runtime that a package pulled in, get mixed in, the inventory drowns in noise. **The user declares** what to keep watching, and the tool enforces it.

> **Upgrade every `pqcota-ingest` that reads the policy file before you add a `node` column** (from v0.27.0). An ingest of v0.26.1 or earlier ignores the sixth column, so it applies a rule meant for one node to **every node**: an `exclude` written for one node removes that asset everywhere.

```csv
action,runtime,lib,app_key,note,node
exclude,*,*,/usr/bin/python*,the package's python runtime — not a managed target,
exclude,openssl,libcrypto.so.*,*,exclude this whole family,
include,openssl,libcrypto.so.3,/opt/apps/payment-gw,an exception for the payment gateway only,
exclude,openssl,libcrypto*,,"OS package, managed by the OS",pay-db
```

- An empty cell and `*` both mean "all" in `runtime`, `lib` and `app_key`. Patterns are globs. With no rules, **everything is managed** (included by default).
- **The last rule that matches decides.** Every asset starts as managed; the rules are read top to bottom, and each rule that matches sets it to excluded (`exclude`) or managed (`include`). So an `include` placed **after** an `exclude` keeps one asset of an excluded family, and an `exclude` placed after an `include` wins over it.
- A shared `.so` has several apps using it, so a rule applies if **even one of them matches**.
- **`node` limits a rule to one node** (from v0.27.0). The value is compared, exactly, with the node ID of the snapshot (the `target_node_id` of the results, the ID that `-history` shows). It is not a pattern: **only an empty cell means every node**, and `*` is the literal node ID `*`. To name several nodes, write one rule per node. The last line above excludes `libcrypto` on `pay-db` only; the same library stays managed on every other node. Its order with the other rules counts as for any rule.
- **The `node` column is read only when the header names it.** A file with the header `action,runtime,lib,app_key,note`, or with no header, has five columns. A value beyond the columns of the file, or a header with other names or another order, stops with status 2 before the store is opened, naming the row and column; nothing is stored. A note that contains a comma must be in double quotes; earlier versions dropped what followed the comma.
- When a rule names a node that has no result in this load, the summary prints a `note:` line (to catch a typo). It changes nothing else, and the exit status stays the same.
- Changing a rule for one node reprocesses only that node. The other nodes, loaded again with the same results, return their existing observation (`reused`).
- **Excluded is not "absent".** The load summary and the inventory view announce how many were removed. If things vanished without notice, the inventory would be lying that "there is no such asset".

## ② CBOM intake: import results produced by an external tool

For the runtimes a collector **observes directly**, source and build artifacts are **delegated, not scanned**. pqcota **receives** the standard CycloneDX that CBOMkit produced in the user's CI, and validates, normalizes and loads it. pqcota does not run CBOMkit. → [discovery/README ②](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/README.md)

### `pqcota-cbom-ingest`

```
pqcota-cbom-ingest <cbom.json | -> <target-node-id>
```

It receives, validates and loads a CycloneDX. A non-conforming one is refused and not stored.

| Argument | What it does |
|---|---|
| `<cbom.json>` | the CycloneDX file to receive. `-` means stdin (CI injection, below) |
| `<target-node-id>` | which node's asset to anchor that CBOM to |

If `env PQCOTA_DSN` is set it persists in Postgres, and if not it only prints an in-memory summary.

> **Refusal is deterministic validation, not judgement.** There is one reason for refusal today: a **non-conforming structure** (malformed JSON · not CycloneDX (`bomFormat`) · an unsupported `specVersion`). `ImportCBOM` puts signature verification as its first gate, but this command has no place to be given a key, so that gate does not stand, and the command says so on stderr every time it runs. Both are decided mechanically. Conversely, a missing `target_node_id` binding is **not a refusal**: it is routed to the scope decision, and an asset without `pqcota:` properties is **not a refusal** either: it is simply not parsed, with unknown strength. "Throw away what cannot be trusted, but never say something is absent because it was not seen."

`ImportCBOM` validates the structure and the anchor (the signature gate is not wired: see the note above). What passes converges into the same history as above, through the observation lane (`detection_method=source/artifact`). Adapter: `pkg/inventory/ingest`.

> **The note under `pqcota-ingest` applies here too.** An external CBOM loaded under a node that pqcota also observes at runtime
> becomes that node's latest snapshot, with only the CBOM's findings in it. The runtime snapshots stay in the history, but the latest
> view and the provisioning before-capture read the CBOM snapshot. A comparison that takes the latest snapshot compares against
> the CBOM snapshot; a comparison between two earlier snapshots you name is not affected. A plan that names a
> runtime snapshot explicitly still resolves to it. To keep a CBOM out of the runtime view altogether, load it as
> source evidence (`--source-evidence`, below).

> **Injecting from a CI pipeline**: you can pipe CBOMkit's output straight in without an intermediate file (GitHub Actions, GitLab CI and so on):
> ```bash
> cbomkit scan ./repo | pqcota-cbom-ingest - cmdb://payment-gw
> ```
> CI knows what it is building, so it pins `target-node-id` here (without an anchor it is routed to the scope decision, see [pqcota-discovery README](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/README.md)).

### Source evidence: `pqcota-cbom-ingest --source-evidence`

```
pqcota-cbom-ingest <cbom.json | -> [target-node-id] --source-evidence
                   [--preset <id>] [--source-map <file>] [--allow-unmatched-rules] [--dry-run] [--json]
```

With `--source-evidence` the CBOM is **not** turned into a snapshot. It is kept as **source evidence**: the crypto items the CBOM
reports and the source locations it gives for them, for review. Nothing in the runtime view, the history or the provisioning
before-capture changes. Without the flag the command behaves as described above.

What is stored, in one transaction for the organization: the CBOM exactly as received, the mapping files used (below), the
conversion result, and a receipt. Receiving the same CBOM again with the same mapping adds only a receipt. Read it back with
[`pqcota-source-evidence`](#pqcota-source-evidence).

| Option | What it does |
|---|---|
| `[target-node-id]` | optional. Recorded as given in the receipt; it is **not** checked against the scope master |
| `--dry-run` | converts and prints the preview, writes nothing and does not open the database |
| `--json` | machine-readable output, `format: "pqcota-source-evidence/v1"`, `kind: "ingest"`. It says whether the result was stored, where (`storeKind`, `persistent`) and, if refused, why (`refusals`) |
| `--preset <id>` | applies a built-in mapping (list them with `pqcota-source-evidence --presets`) |
| `--source-map <file>` | applies your own mapping file (at most 256 KiB) |
| `--allow-unmatched-rules` | accepts a mapping rule that matched nothing in this CBOM; the result simply has no locations from that rule |

**What it reads.** The standard CycloneDX fields of every `cryptographic-asset` component (name, asset type, OID, algorithm
properties, `evidence.occurrences`) are always read. Other components are only counted. `properties` are kept as the tool's own
values, never as a pqcota verdict. A location is shown as a **reported location for review**: the CBOM does not say whether it is a
call, a declaration or a comment, so neither does pqcota. Line and column numbers are shown as reported; they are turned into
1-based numbers only when the counting base is known. The standard `line` field does not state its base, so it is shown as
reported.

**Checked with real tool output.** The standard fields have been checked against the actual output of these tools:

| Tool | Input | What pqcota read | Through |
|---|---|---|---|
| CBOMkit (`cbomkit-action` v2.3.0) | a Java 21 example written for the check; CycloneDX 1.6 | `evidence.occurrences.location` and `line`, without a preset | pqcota v0.12.0: the location chosen in a plan stayed the same reference through approval and into the generation record, with and without a guide |
| CBOMkit (`cbomkit-action` v2.3.0) | a Python 3.13 example written for the check, using `pyca/cryptography` 50.0.2; CycloneDX 1.6 | `evidence.occurrences.location` and `line`, without a preset | pqcota v0.12.0: the location chosen in a plan stayed the same reference through review, signing and the generation record, without a guide |
| CryptoScan 1.5.0 | a C example written for the check (OpenSSL 3 EVP); CycloneDX 1.6 | `evidence.occurrences.location` and `line` (the tool's `symbol` is kept), without a preset | pqcota v0.12.0: the same, without a guide (no guide in the catalog fits this code) |

CBOMkit, Java example:

- The CBOM held 14 locations. Six calls had been marked in the example as expected locations, and all six were reported at exactly those lines.
- The paths and lines are kept as the tool reported them. The paths start with the directory the source was mounted at for the tool (`ws/`), and the counting base of the line is not stated, so it is shown as unknown.
- **Limits seen in this run:** a key generator whose algorithm name was passed in a variable was not reported, and a 256-bit AES-GCM key was reported as 128 bits. **Seen in an earlier run** of the same version on other code (2026-11-10): calls to the Bouncy Castle lightweight API (`MLKEMGenerator` and the like) were not reported.

CBOMkit, Python example:

- The consolidated CBOM held 6 locations in `evidence.occurrences`, all read without a preset. They pointed at 3 distinct source lines, all key-generation calls (AES-GCM key, RSA-3072 key, EC P-256 key).
- The location referenced in the plan was the RSA-3072 key generation at line 27, and that reference was kept through review, signing and the generation record.
- **Limits seen in this run:** the calls that encrypt, wrap the document key with RSA-OAEP, sign and hash were not reported for this example.

CryptoScan, C example:

- The CBOM held 3 locations. Two of the expected locations were reported at exactly their lines: the two key-generation calls, at the algorithm name strings `"RSA"` and `"P-256"`.
- **Limits seen in this run:** the OpenSSL EVP calls (AES-GCM encryption, RSA-OAEP key wrapping, ECDSA signing) were not reported, and an `#include <openssl/rsa.h>` line was reported as a location. The same was seen on 2026-11-10 with the same version and input.
- Only C was checked. C++ was not.

Each row is what one tool version reported for one example. It does not describe the tool's detection range.

**Mappings.** Some tools put source locations in `properties` instead of `evidence.occurrences`. A mapping tells pqcota where to
read them. Two presets come built in:

| Preset | Checked against | Reads |
|---|---|---|
| `cdxgen-dotnet-sourcelocation@1` | cdxgen 13.7.0, .NET 8 project | `cdx:crypto:sourceLocation` (`path:line:column`, several per component) |
| `dosai-cyclonedx-location@1` | dosai 5.0.0.0 CycloneDX output, .NET 8 project | `dosai:location` on `cryptographic-asset` components |

A preset is checked only against the tool version listed. In both, lines count from 1 and the column's base and unit are
`unknown`, so columns are shown as reported. For another tool, write a mapping file:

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

- `combined` reads one property whose value holds a whole location. The parsers are `path:line` and `path:line:column`. Numbers
  are taken from the right, so `C:\src\a.cs:12:5` works. Without `"each": true`, several values in one component are an error.
- Instead of `combined`, `file` with optional `line` and `column` reads separate values. Each is `{"property": "<name>"}` or
  `{"pointer": "<JSON Pointer inside the component>"}`. Add `"array": "<pointer>"` to read one location per element of an array.
- `lineBase` is required: `0`, `1` or `"unknown"`. A column needs `columnBase` and `columnUnit` (`byte`, `utf16`, `codepoint` or
  `unknown`). Write `"unknown"` when you have not checked it. The value is then shown as reported, not converted.
- Unknown keys and other `format` versions are refused. Change `revision` whenever you change the file.

**When it refuses.** A mapping you name must convert without errors. Two values where one was expected, a value that does not fit
the parser, a missing field, or an invalid line or column all mean **nothing is stored** (exit code 1, the preview also exits 1). A
rule that matched no component is refused too, unless you pass `--allow-unmatched-rules`. A malformed mapping file or an unknown
preset stops the command before the CBOM is converted (exit code 2). Options it does not know also exit with 2, so a mistyped flag never
falls back to writing a snapshot.

**Size limits.** The CBOM may be at most 32 MiB and a mapping file at most 256 KiB. A larger file is not read to the end: a CBOM
over the limit exits with 1, a mapping file over the limit with 2 (like any other unusable mapping). Nothing is stored either way.

```bash
# look first, then store
pqcota-cbom-ingest cbom.json --source-evidence --preset cdxgen-dotnet-sourcelocation --dry-run
pqcota-cbom-ingest cbom.json web-01 --source-evidence --preset cdxgen-dotnet-sourcelocation
```

`env PQCOTA_DSN` stores it in Postgres. Without it the result is kept in memory and is gone when the command ends; the output says
which.

## ③ Query: read what has accumulated, read-only

The key distinction is **file collation (volatile, local) vs a central store query (persistent, a separate process)**.

### `pqcota-discover-view`

```
pqcota-discover-view <results-dir> [nodes.json] [topology-out.dot]
```

| Argument | What it does |
|---|---|
| `<results-dir>` | collates the retrieved `CollectionResult` JSON files on the spot |
| `[nodes.json]` | maps observed IPs to node names (`10.0.0.9` → `node-c`) |
| `[topology-out.dot]` | writes the communication topology as DOT (colour = grade) |

It prints the discovered assets (OpenSSL, JCA) and the grade of each observed communication edge. **It does not use the store**: it is a volatile view.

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

Run with no arguments it prints **the latest snapshot of every node + a grade tally**. The `▸` machine header (endpoint and profile) and `@` app labels (a shared `.so` shows several) are attached. `env PQCOTA_DSN` is required (it reads the append-only history and the machine metadata in Postgres).

| Flag | What it does |
|---|---|
| `-history <node>` | lists that node's snapshots **oldest first**: seq, load time, ruleset, findings and edges counts, gaps |
| `-snapshot <id>` | **detail of a single snapshot**: the asset table + that snapshot's **observed edges** (the cumulative view prints only totals, so they unfold only here) |
| `-diff <past-id>,<latest-id>` | the **changes** between two snapshots: `added`, `removed`, `changed` |
| `-observations <node>` | lists that node's **observations**: load time, snapshot, source results and their `collected_at` range, load attempts (below) |
| `-observation <seq>` | one observation: its **source results** and every **load attempt** with each result's signature check (key fingerprints only) |
| `-source-result <rule>:<hash> -out <file>` | writes **one stored source result** to a file, after checking its hash; `-part` picks the whole result, its CBOM or its raw capture (below) |
| `-cbom <node>[@<snapshot-id>] -out <file>` | writes **one stored snapshot as a CycloneDX 1.6 document**: the node's current snapshot, or the one named (below) |
| `-cbom <target> … -out-dir <dir>` | writes **one document per target and a `manifest.json`** into a new directory; repeat `-cbom` for each target (below) |
| `-topology <out.dot \| ->` | writes the **observed topology** as DOT: every node's current snapshot, one line per stored record (below) |
| `-init-schema` | creates the inventory tables and exits. It takes no other option ([setting up the database](#setting-up-the-database)) |

**`-observations` and `-observation` show where each observation came from** (from v0.21.0). The list gives, per observation, the load time (`loaded`, when it was loaded, not when it was observed), the snapshot, the number of source results, the range of their `collected_at` times (`collected`), the number of load attempts, and whether it reprocesses an earlier observation. One observation shows its source results (collector, `collected_at`, hash rule and hash) and every load attempt with, for each result, its signature check and key fingerprint. Observations loaded before v0.21.0 have no source record and say so. A restored observation (below) says when it was restored and its number in the original history; its load attempts are marked `recorded before the restore`, because their times and signature checks are copied from the kept history, not checked again.

**`-source-result` writes out one of those source results** as it was stored (from v0.22.0). Give the hash rule and the full hash exactly as `-observation` shows them, and a file with `-out`:

| `-part` | What is written |
|---|---|
| `result` (default) | the whole result as JSON: envelope, CBOM, raw capture, connections and the signature of the first copy received |
| `cbom` | the CycloneDX body (`cbom_cyclonedx`) byte for byte. For a CBOM loaded with `pqcota-cbom-ingest <file> <node>`, it is the file you loaded |
| `raw` | the raw capture (`raw_capture`) byte for byte; its format (`raw_format`) is given on standard error |

- **The hash is checked before anything is written**, for every `-part`: the stored result as a whole has to hash to the hash you asked for. If it does not, nothing is written and the status is 1. The rules `pqcota-result-canonical/v2` and `pqcota-result-canonical/v1` (source results stored before v0.26.1) are checked; an unknown rule is refused the same way.
- **Argument errors stop with status 2 before connecting:** a reference that is not `<hash rule>:<64-character hash>`, a missing `-out`, an unknown `-part`, `-part` or `-out` without `-source-result`, or another query option alongside. No file is written.
- **The signature is the first copy's.** A result loaded again may arrive with another signature. Those signatures, and whether each was verified, are in each load attempt (`-observation`); the file does not stand for them. The hash does not cover the signature, so the check does not show that the stored signature is unchanged.
- The `result` file is not the bytes that were received: the store keeps the result as JSON, so key order and spacing differ. What is the same is the result, and so its hash.
- If the part asked for is empty (a capture with connections only has no CBOM), nothing is written and the status is 1. An existing file is not overwritten. The bytes are never printed to the terminal.
- Standard error names the node, the collector (or "not stated"), the time in the result, when it was first stored, and the size and SHA-256 of what was written.
- Results loaded before v0.21.0 were not kept, and `pqcota-prune` removes the source results of the observations it deletes; for those it says there is no such source result.
- A CBOM kept with `pqcota-cbom-ingest --source-evidence` is not a source result. Write it out with `pqcota-source-evidence --input` instead.

**`-cbom` exports one stored snapshot as a CycloneDX 1.6 document** (from v0.23.0), for tools outside pqcota. Name the node for its current snapshot, or `<node>@<snapshot id>` (as `-history` shows the id) for that snapshot, and give a file with `-out`. One document is one snapshot of one node: snapshots of different nodes were stored at different times, and a document has one timestamp.

| In the snapshot | In the document |
|---|---|
| an OpenSSL, JCA or CNG finding | a `library` component. Its version only if it was observed; an OpenSSL path also goes in `evidence.occurrences` |
| an app key on a finding | an `application` component that `dependsOn` that library. It stands for the app key, not a process: several processes can share one key |
| an algorithm the CNG listed | a `cryptographic-asset` component under its CNG name, one for each library that listed it, which that library `provides`. Its CNG class is kept as a property; `primitive` is set only when the class settles it, not for `cipher` or `rng` |
| an observed communication record (from v0.24.0) | a `cryptographic-asset` component with `assetType: protocol`: `protocolProperties.type` is `tls`, `ssh`, `other` for QUIC (the protocol is kept as a property) or `unknown`, and the cipher is the cipher suite. The negotiated group, the quantum-resistance grade, the role, the peer, the port, the count and the first and last time it was seen are `pqcota:` properties. The application whose socket it was `dependsOn` it |
| the JDK and provider versions of a JCA finding (from v0.29.0) | `pqcota:` properties on its `library` component: the summaries `pqcota:jca.jdk_vendor` and `pqcota:jca.jdk_version` as shown on screen, `pqcota:jca.providers` (JSON) when all variants share one provider structure or `pqcota:jca.providers_summary` with the reason when they do not, and for each variant `pqcota:jca.instance.detail` (JSON: its two JDK sources, their disagreement and its providers) next to the existing `pqcota:jca.instance`. A finding from an older collector has none of the new ones |
| readiness, FIPS and remediation verdicts, detection method, evidence strength | `pqcota:` properties only, never standard fields |
| node, snapshot id, ruleset, content fingerprints (v1, and v2 from v0.29.0), completeness, assets excluded by scope | `pqcota:` properties in `metadata` |
| each observation of this snapshot and its source results | `pqcota:observation` and `pqcota:source_result` in `metadata`, with each result's original observation time; an observation loaded before v0.21.0 says it has no source record |

- **Only relations a collector observed are made.** No algorithm-use relation comes from matching app keys, and a communication record is never related to a library. The algorithms of OpenSSL and JCA are not exported: the inventory does not keep them per library.
- **A communication record is one node's record, not a connection.** The document has this node's records only; the node that observed a record is always this node, and its role says whether it opened the connection or accepted it. When both nodes observe the same connection, each node's document has its own record, so client and server records added up are not a number of connections. One connection pattern can also be several records when the application was identified for some connections and not for others. The role and the port are each kept as stored: an older record can have a port without a role. Values that were not recorded (the port, the cipher, the negotiated group, the times, the application) are left out, and a record without an application says that it was not identified. The protocol version is not observed, so it is never set.
- **Times are kept apart.** `metadata.timestamp` is the export time. When the snapshot was stored (a load time) and when each source result was observed are separate properties.
- **What is not exported is counted.** Findings whose runtime was not identified (they keep no component name; write out their source result with `-source-result`) are not listed; their count is in `metadata`, next to the number of communication records exported. Assets excluded by the scope policy are counted with the note that exclusion is not absence.
- A missing node or snapshot, a snapshot of another node, or an existing file means nothing is written and the status is 1. A malformed target, a missing `-out`, `-part`, or another query option alongside stops with status 2 before connecting.
- Standard error names the node, the snapshot and how it was chosen, its load time, the number of observations, what was exported and counted, and the size and SHA-256 of the file. The document is checked with the same check as a received CBOM before it is written.

**`-out-dir` exports several targets at once** (from v0.25.0, Linux only). Repeat `-cbom` for each target, for example `-cbom web-01 -cbom db-01@<snapshot id> -out-dir export`; a node ID can contain a comma, so one `-cbom` is always one target. The directory must not exist yet.

- **One document per target, plus `manifest.json`.** Each document is the same, byte for byte, as `-out` would write for that target at the same moment. A file is named after its node, made safe for a file name, followed by 12 characters of a hash of the target (`web-01-24af8593ab98.cdx.json`), so nodes whose names differ only in case or in characters a file name cannot hold still get different files. Names are checked for collisions before anything is written.
- **The manifest** lists, in the order given, each target's node, how the snapshot was chosen (`current` or `named`), the snapshot ID and when it was stored, the file name, its SHA-256, the number of components and of communication records. It says that the documents are snapshots stored at different times, and that client and server records in different documents are not paired or added up.
- **Each target's snapshot is chosen once.** A load that arrives while the export runs does not change which snapshot a document and its manifest line describe.
- **All or nothing until the directory appears.** Every target is read and every document built first; if one target fails, nothing is written and the status is 1. The files are written into a temporary directory `.pqcota-cbom-…` next to the destination and then moved into place with a rename that never replaces an existing directory. If the destination appears in the meantime, or the file system cannot do such a rename, nothing is written and the status is 1. The temporary directory of a run that was killed before that point is left behind and not removed automatically; another run may own it.
- **Once the directory appears it is complete.** If confirming that it reached the disk fails after that, the directory is kept, the status is 1, standard error says the output is complete but its durability was not confirmed, and no success lines are printed. A run killed right after the move also leaves a complete directory without success lines, so judge success by the status.
- More than one `-cbom` with `-out`, `-out` with `-out-dir`, the same target twice, or `-out-dir` on another system stops with status 2 before connecting. The directory is `0700` and the files `0600`.

The query does not create tables. If they are missing it points to `-init-schema` and stops with status 1, and it runs with an account that can only read.

The **direction convention of `-diff`: first argument = past, second = latest** (`added` = present only in the second, `removed` = present only in the first). Giving them in reverse time order makes the direction read backwards, so **it warns if they are reversed.** The finding id is a hash of (node, name, runtime, fork, and for OpenSSL the library path when the input has it), so **even when the version changes it is caught as a `changed` of the same asset**, and two installations with the same file name on one node stay two assets. If the rulesets differ, it warns that a difference in derived values may be a recomputation result.

**The JCA line shows the JDK and provider versions** (from v0.29.0, with collector 0.2.0). `jdk="…"` and `vendor="…"` are the finding's summary, and `provider_versions=` lists each provider's version in registration order. A summary is one value **only when every variant's value is known and equal**. Otherwise it gives the reasons, in this order: `varies (N variants)` (the variants hold different values), `sources disagree in M of N variants` (inside one variant, the running JVM and `<java home>/release` report different versions; neither is picked), `not observed in U of N variants` (that value is not known for some variants). A known value is never written as the whole finding's value when another variant's is unknown. Each variant then shows its own `jdk=`; where its two sources disagree, both are shown. A vendor reported differently by the two sources is not a disagreement; it is shown as `<running JVM> (release file: <release>)`. A provider whose version was not observed (the static fallback) shows `unknown`. Results from an older collector show none of this, and their lines do not change.

**Snapshots accumulate only at change points.** Observing the same state again does not create a new snapshot and leaves only an **observation record** (lightweight), so the `obs` and `observed` columns of `-history` show "how many times and until when that state was re-confirmed". So the heavy storage grows **only as many times as there are changes**, yet the evidence that "it was scanned every time" is kept.

**Edges are drawn from the observing node** (from v0.18.0). `web-01 → 10.0.0.9:443` is a connection `web-01` opened, `web-02 ← 10.0.0.1 (on :443)` one that `web-02` accepted, and `↔ … (role not confirmed)` one whose role netcap could not confirm. When both nodes observe the same connection each keeps its own record, so the totals add a line `by role: client side … · server side … · role not confirmed …` and do not add the sides up as one count of connections. The line appears only when there are server-side or unconfirmed records. `-snapshot` lists, under an edge, the libraries observed in the same snapshot with the same app key as that edge (`same app key in this snapshot: libssl.so.3 3.0.13`). It is not evidence that the connection used them. Several processes can share an app key (an executable path, a systemd unit), so it does not show that the process behind the connection loaded them either. Declared apps are laid over client records only.

**The latest snapshot is the last state loaded, not the bottom row.** Because a state seen before reuses its earlier snapshot, content that goes A → B → A leaves two snapshots, A and B, and the node is in state A. A node's latest snapshot is the one its most recent observation record points to; the view with no arguments, the load summary and the provisioning before-capture all read it. `-history` marks that row `← current (last ingested)`. For history written without observation records, the newest snapshot is taken.

**`-topology` draws what is stored, as it is** (from v0.20.0). It reads every node's current snapshot and writes Graphviz DOT; render it with, for example, `dot -Tsvg topology.dot -o topology.svg`.

- **One line is one stored record.** When both nodes observe the same connection there are two lines: the client node's record, drawn from its app to the peer, and the server node's record, drawn from the peer to its app. Each line names the node that observed it, its role, and that record's count (`×3`); the counts are not added up. A record whose role was not confirmed is a dashed line with no arrow.
- **The app at each end is the observing node's.** A record only knows the app on the side that observed it, so the other end is the peer node or address.
- **A peer is tied to a node only when its IP belongs to exactly one registered endpoint** (`pqcota-hosts`). An unregistered address, or one shared by several registered nodes, is a note box that says which. The registered IP is the one SSH reaches, so a node reached on another of its addresses also shows as an address.
- **Libraries hang off an app by a dotted line** when they were observed in the same snapshot of the same node with the same non-empty app key. That is not evidence that the connection used them.
- **Each node shows its own time**: the last time its current snapshot was loaded (UTC), or, for older history without load records, when the snapshot was created. A load time is not an observation time; loading the same result again updates it. Nodes are loaded at different times, so the picture is not one moment.

With `-` the DOT goes to standard output and the one-line summary to standard error; with a path the summary goes to standard output. `-topology` takes no other query option.

### `pqcota-source-evidence`

```
pqcota-source-evidence [--limit N] [--json]
pqcota-source-evidence --id <interpretation-id> [--json]
pqcota-source-evidence --input <sha256> --out <file>
pqcota-source-evidence --map <sha256> --out <file>
pqcota-source-evidence --presets [--json]
```

Reads the source evidence stored by `pqcota-cbom-ingest --source-evidence`. Read-only: it does not create tables, so an account
that can only `SELECT` is enough. `env PQCOTA_DSN` is required, except for `--presets`.

| Flag | What it does |
|---|---|
| (none) | lists stored conversions, newest first: CycloneDX version, the tool the CBOM names, the mapping used, item and location counts, how often it was received and the target nodes given (user-specified). Receipts are counted up to the latest 100 per conversion; beyond that it says "more than 100" and the target nodes are those of the latest 100 |
| `--id <id>` | one conversion: its latest 100 receipts, then every item and its reported locations. If there are older receipts it says so (in `--json`, `receiptsTruncated: true`). The same location reported more than once is shown on one line, and every original pointer is listed under it |
| `--input <sha256> --out <file>` | writes the CBOM exactly as received to a new file. It checks the hash first, does not overwrite an existing file, and never prints the bytes to the terminal |
| `--map <sha256> --out <file>` | the same for a mapping file used in a conversion |
| `--presets` | the built-in mappings and what they were checked against |
| `--json` | `format: "pqcota-source-evidence/v1"`, `kind: "interpretations"`, `"interpretation"` or `"presets"`. The detail keeps every location separate and gives the on-screen grouping as `displayGroups` |

Paths, symbols and context come from the CBOM. They are shown as text with control characters escaped, and nothing is opened or run.
Another organization's evidence (`PQCOTA_ORG`) is not visible.

## ④ Retention policy: truncate old change points

### `pqcota-prune`

```
pqcota-prune [-older-than 90d] [-keep-last N] [-apply]
```

| Flag | What it does |
|---|---|
| `-older-than <duration>` | truncates change points older than this (e.g. `90d`, `720h`) |
| `-keep-last <N>` | keeps each node's most recent N change points |
| `-apply` | actually deletes. **Without it only the plan is shown** (dry-run by default) |

**Pruning also removes the sources of the observations it deletes** (from v0.21.0): their links to source results, their load attempts, and any source result that nothing else refers to. A kept observation that was marked as reprocessing a deleted one loses that mark. Reloading the same results is only recognized while their observation is kept: after pruning, loading the results of a deleted observation again makes a new observation.

**A node's history can be restored from a kept copy** (from v0.28.0). This is a programming interface for a migration tool, not a command: `history.ObservationRestorer` in `pkg/inventory/history`. It writes each observation back with its original key, times, source results, snapshot and load attempts, one node at a time in the original order. It checks that the copy agrees with itself: each result's hash, the observation key, the snapshot's content fingerprint and the reprocessing mark. **That is not proof the copy is genuine.** A copy changed together with its hashes passes, and the signature checks in the load attempts are copied as recorded. Restore only a copy you trust. It refuses a node that already has observations from normal loads, and stops taking new observations for a node once a normal load has been recorded there. Sending an observation that is already restored again changes nothing. An observation whose load time is at or before a pruning cut on that node is refused unless allowed explicitly; one restored that way is marked `older than a pruning cut`, and the next pruning may remove it again.

**From v0.29.0 a restore also carries each snapshot's stored v2 fingerprint** (`RestoreInput.ContentHashV2`). A migration tool reads it from the kept copy with `StoredFingerprints` (`history.SnapshotFingerprints`); it is empty for a snapshot stored before v0.29.0, and the restore writes it as given. A snapshot is refused as a duplicate only where the original store would have folded it: by the v2 fingerprint when the record has one, by the v1 fingerprint when it does not. So two snapshots with the same v1 and different v2 are restored separately, and so are a snapshot stored before the upgrade and the same content stored by the first load after it. A tool written for v0.28.0 that leaves the field empty still restores; the snapshots are then kept without v2, and the next load of each content adds one snapshot.

**Pruning a restored observation keeps the restore record.** The observation, its links, load attempts and snapshot go as for any observation, but the record of what was restored, when, and from which number in the original history stays as an audit trail. That observation cannot be restored again. If pruning removes the records of a normal load made after a restore, the node is marked closed to restoring first, so removing those records does not reopen it.

If you give both axes, the decision is **conservative** (only when both allow discarding). With no policy at all, it refuses.

Three invariants: **the latest is untouchable** (each node's latest snapshot, which is the last state loaded, and its newest change point are never deleted by any policy: the latest is the basis of the inventory view and of the provisioning before-capture), **no modification** (the remaining snapshots stay byte for byte), and **the fact of truncation is recorded** (`-history` announces it with a `⌫` line; without it a gap in the history would read as "not observed"). It is **deliberately separated** from the query commands. If a read tool also performed destructive actions, one mistake would erase the history.

## ⑤ Metadata · declaration import

Endpoints are filled by `pqcota-hosts --dsn` (pqcota-discovery), and profiles and declarations are filled by the two below. → [the collector and access-prep command map](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/cmd/README.md)

### `pqcota-profile`

```
pqcota-profile [--dsn <postgres>] <profiles.csv>
```

| Argument · option | What it does |
|---|---|
| `<profiles.csv>` | machine profiles (`display_name`, `environment`, `role`, `owner`, `location`, `labels`). The source is the CMDB |
| `--dsn <postgres>` | if given, upserts into the inventory, under the organization named by `PQCOTA_ORG` (the default organization when it is unset). If not, it only shows the parse result |

It is **human-facing metadata** kept separate from identity. It fills the `▸` header of the view.

### `pqcota-declare`

```
pqcota-declare [--out <dir>] <declaration.csv>
```

| Argument · option | What it does |
|---|---|
| `<declaration.csv>` | the user's declared inventory (`node_id`, `crypto_runtime`, `component`) |
| `--out <dir>` | the output directory for `CollectionResult` JSON (default `declared-results`) |

**It is not an observation.** `detection_method` goes out empty. If you load the JSON it produces with `pqcota-ingest <dir>` (①), it becomes the baseline for a comparison.

## When to use what
- To **collate the retrieved result files once and look at them on the spot** → **`pqcota-discover-view`** (no store needed, volatile).
- To **query centrally the cumulative inventory that several nodes built up over time** (including endpoints, profiles and app labels) → **`pqcota-inventory`** (Postgres).
- To **keep an external CBOM as source locations for review, apart from what runs** → **`pqcota-cbom-ingest --source-evidence`**, read back with **`pqcota-source-evidence`**.

> The logic lives in `pkg/inventory/` (the loading adapter `ingest`, view rendering, `RenderStore`, the machine metadata `MetaStore`, the hosts parser), including normalization and the history store, and these commands are thin entry points that assemble it.
