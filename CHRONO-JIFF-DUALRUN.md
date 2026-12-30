# CHRONO-JIFF-DUALRUN: ZZ1 tier-1 batch 2 on tokenkit

Date: 2026-12-22. Lane ZZ1. Source inventory:
`engineering-standards/docs/CHRONO-INVENTORY.md` (tokenkit is tier 1,
effort S). Precedents: clock-kit `CHRONO-JIFF-PILOT.md` (83b1d7d), time-kit
`CHRONO-JIFF-DUALRUN.md` (30ceda1), XX2 batch 1 (auditlog 593e391, authbox
76eb4dc, billing-kit c7f0996).

## Verdict

tokenkit's chrono surface is the two optional JWT time claims
(`StandardClaims::exp`, `iat`), their numeric-seconds serde, and the TTL
stamping arithmetic. Timestamp-only: no timezone-aware code, no civil-date
arithmetic beyond now plus TTL. The jiff arm agrees with the chrono arm:
**0 mismatches** across 268 numeric serde round trips, 10 TTL advances, and
an end-to-end token payload check. The `jiff` feature now selects jiff's
`Timestamp`; chrono stays the default for one release.

## Inventory (before this change)

| file:line | item | kind |
|---|---|---|
| Cargo.toml:17 | `chrono = { version = "0.4", features = ["serde"] }` | dependency edge |
| src/claims.rs:1 | `use chrono::{DateTime, Utc}` | import |
| src/claims.rs:24 | `with = "chrono::serde::ts_seconds_option"` (exp) | serde |
| src/claims.rs:26 | `pub exp: Option<DateTime<Utc>>` | typed field |
| src/claims.rs:32 | `with = "chrono::serde::ts_seconds_option"` (iat) | serde |
| src/claims.rs:34 | `pub iat: Option<DateTime<Utc>>` | typed field |
| src/service.rs:1 | `use chrono::{Duration, Utc}` | import |
| src/service.rs:560 | `let now = Utc::now()` in `stamped_standard` | timestamp |
| src/service.rs:565 | `now + Duration::seconds(ttl_secs)` | date arithmetic |
| src/lib.rs:560 | test claims `exp: Some(Utc::now() + Duration::seconds(3600))` | test |
| tests/config_matrix.rs:448,452 | test claims `exp: Some(Utc::now() + ...)` | test |

Numeric-only chrono uses (not migrated, they stay chrono in both arms):
src/lib.rs:34,92,672,698 and the `timestamp() as u64` helpers in
tests/algorithms.rs:133, tests/config_matrix.rs:38,234,
tests/mutant_kills.rs:16, tests/rotation.rs:32, tests/validation.rs:29.

Classification of the migrated surface: 0 date-only; 2 timestamp reads
(now, TTL advance); 0 timezone-aware; 2 serde conversions; 2 typed fields;
1 dependency edge.

## What was built (strangler phase 0 to 2)

- `jiff = { version = "1.1", features = ["serde"], optional = true }` and a
  plain `jiff` feature (`jiff = ["dep:jiff"]`). Non-default.
- `StandardClaims::exp`/`iat` are `Option<jiff::Timestamp>` under the
  feature, serialized with `jiff::fmt::serde::timestamp::second::optional`,
  the exact numeric-seconds equivalent of `chrono::serde::ts_seconds_option`
  (the JWT wire form). The chrono arms are unchanged and re-gated on
  `not(jiff)`.
- `stamped_standard` reads through two new helpers, `claims_now()` and
  `claims_plus_secs()`, one arm per engine. The jiff arm saturates at
  jiff's range ends where the chrono arm would panic on overflow (a
  deliberate hardening, documented in the helper).
- Also fixed in this commit: a duplicated `#![deny(missing_docs)]` in
  src/lib.rs that made `clippy -D warnings` red on the untouched tree.

## Differential corpus

`tests/chrono_jiff_dualrun.rs`, gated on the `jiff` feature (chrono is
always compiled here, so it is the reference arm): 16 named whole-second
edges plus a 256-value seeded xorshift sweep. Edges include the epoch and
its neighbours, leap days 2000 and 2024, month end, year end, 2038, jiff's
timestamp extremes and one past each, and `i64::MIN`/`i64::MAX`. TTL
differential values: 0, plus or minus 1, 59, 60, 3600, 86400, 604800, one
year, one century. The token check mints a real token from jiff-typed
claims and decodes it with `jsonwebtoken`'s validation.

## Differential result

- Numeric-seconds serde (render plus cross-parse in both directions):
  268 compared, **0 mismatches**. Classified: 4 values accepted by chrono
  but outside jiff's year range; both engines render `null` for the values
  neither can represent.
- TTL arithmetic: 10 compared, **0 mismatches**.
- End-to-end token: the payload's `exp` and `iat` are JSON numbers (the
  form `jsonwebtoken` validates), the same claims type decodes its own
  token back to the same seconds.

## Switch and deletion step

- The reads switched behind the feature in this commit: the two claim
  fields, their serde modules, and the stamping helpers. chrono remains the
  default for one release.
- Deletion step (next release, after the chrono to jiff ADR): remove the
  chrono dependency, delete the `jiff` feature toggle, keep the jiff serde
  modules and the jiff arms of `claims_now`/`claims_plus_secs`
  unconditionally, and port the remaining numeric-only test helpers to
  jiff. If the ADR is no-go, delete the jiff dependency, feature, and arms
  instead. The chrono path is not deleted in this lane.

## Deletion executed (lane J1, RUSTSEC-2026-0543)

The documented deletion step is applied: chrono left the dependency graph,
jiff is the only engine, the dual-run differential harness is retired.
Classified-delta notes above are retained as the migration evidence. The
advisory deny (cargo deny advisories, RUSTSEC-2026-0543) is clear.
