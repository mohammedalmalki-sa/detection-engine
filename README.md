# Detection Engine

A defensive security analytics lab that normalizes local JSONL events, stores them in SQLite, correlates event history, and produces investigation-ready JSONL alerts. Built in Rust to exercise safe input processing, reliable error handling, collections, and persistence.

## Architecture

```text
Synthetic logs / endpoint integrity events
               |
       Validate + normalize
               |
     SHA-256 content deduplication
               |
      SQLite event history
               |
        Correlation rules
               |
       SQLite alert store
               |
        JSONL alert export
```

## Quick start

Requirements: current stable Rust/Cargo and a C compiler for bundled SQLite.

```sh
cargo test
cargo run -- ingest lab.db fixtures/events.jsonl
cargo run -- alerts lab.db
```

The included synthetic file contains eight events and should produce four alerts. Re-ingesting exactly the same file inserts zero new events. All IPs are documentation-only addresses.

## Rules

| ID | Signal | Severity | Investigation hypothesis |
|---|---|---|---|
| AUTH-001 | Five failed logins for the same source/user/IP in five minutes | Medium | Potential brute force (MITRE ATT&CK T1110) |
| AUTH-002 | Successful login after at least five failures in the same window | High | Potential valid account abuse (T1078) |
| FIM-001 | File modified or deleted | Medium | Validate expected change with owner |
| IAM-001 | Privileged role grant | Medium | Confirm approval and actor |

These signals are not proof of compromise. Validate with identity, endpoint and change-management evidence. A success resets the failure count for that correlation key. File additions are retained without an alert.

## Input contract

Each line is a JSON object. Required fields: integer Unix timestamp (seconds), nonempty source, and type. Supported types: login_failure, login_success, file_added, file_modified, file_deleted, privileged_role_granted. Login events require user and a valid IP; file events require path; role events require user. Optional event_id and old_sha256/new_sha256 fields are supported. Use unique event_id values to distinguish otherwise identical independent events. Unknown fields/types and invalid rows are rejected before database changes.

```json
{"timestamp":1700000000,"source":"auth-lab","type":"login_failure","user":"analyst-demo","ip":"192.0.2.10","event_id":"example-1"}
```

## Integration with the endpoint project

Run the endpoint integrity agent against an authorized demo directory. Redirect its check output to a JSONL file, then ingest that file. The detection engine recognizes its file-event schema directly. The endpoint agent returns exit code 1 when changes exist; this is expected, not a scanner error. Use an alert ID as an evidence reference in the separate incident management application.

## Reliability and boundaries

- Transactions keep events and derived alerts consistent.
- Exact duplicate normalized events are ignored. Out-of-order timestamps are sorted and alerts are recomputed after each ingestion.
- Equal timestamps use the content hash as a deterministic tie-breaker; a timestamp alone does not establish causality.
- Input is limited to 32 MiB and 100,000 events, with a 32 KiB per-event validation limit. The database has a 100,000-event cap.
- Five-minute windows and severity labels are deliberately simple lab rules. Larger deployments need indexed incremental processing, retention, source authentication, tuning, access control, encryption and trustworthy clock synchronization.
- This is an educational, offline lab, not a production SIEM. Do not ingest real sensitive logs into a public repository or share local databases.

## Verification

The automated tests cover ordered and out-of-order correlation, expired windows, user isolation, malformed input, persistence, duplicate ingestion and file/role signals. The CI definition runs tests and the sample workflow.

## Rule validation and tuning

Correlation logic is isolated in `src/rules.rs` so it can be reviewed without navigating database and ingestion code. Equivalent IPv6 addresses are normalized for correlation keys. The default rule window is inclusive at 300 seconds; a successful sign-in clears that key's failure history. The simple threshold emits an alert on reaching five failures, not continuously while above the threshold. This is not an enterprise detection pipeline.

Run `cargo test` to reproduce the original and added checks for inclusive boundaries, success resets, equivalent IPv6 forms, source/IP isolation, benign file additions and unknown fields. The sample fixture represents synthetic events only; use the companion [lab notebook](https://github.com/mohammedalmalki-sa/my-journey-in-cs/tree/main/labs/cyber-defense) to summarize exported alerts and record hypotheses and false positives.

**Practice task:** change a threshold in a local branch and evaluate a labeled benign and suspicious fixture; record expected versus observed alerts before proposing a change.

Initial implementation and this refresh are AI-assisted. Independent student review and demonstration remain learning milestones.
