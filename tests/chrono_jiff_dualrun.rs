//! Dual-run evidence for the chrono/jiff migration (CHRONO-JIFF-DUALRUN.md).
//!
//! chrono is tokenkit's always-compiled default arm, so this file compiles
//! whenever the `jiff` feature is on: `cargo test --features jiff`.
//!
//! The claims time fields are JWT numeric seconds on the wire. The
//! differential pins the numeric serde mapping, the TTL arithmetic that
//! stamps `exp`, and the end-to-end token payload shape that
//! `jsonwebtoken` validates.

#![cfg(feature = "jiff")]
// Tests assert invariants directly; unwraps keep failures loud.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use chrono::{DateTime, TimeZone, Utc};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokenkit::claims::StandardClaims;
use tokenkit::service::{JwtConfig, JwtService};

/// chrono's JWT numeric-seconds form for the optional claim.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct ChronoStamp(#[serde(with = "chrono::serde::ts_seconds_option")] Option<DateTime<Utc>>);

/// jiff's JWT numeric-seconds form for the optional claim.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct JiffStamp(
    #[serde(with = "jiff::fmt::serde::timestamp::second::optional")] Option<Timestamp>,
);

/// Whole seconds: named edges plus a seeded sweep.
fn corpus() -> Vec<i64> {
    let mut out = vec![
        0,
        1,
        -1,
        951_782_400,      // 2000-02-29
        1_709_164_800,    // 2024-02-29
        1_704_067_199,    // month end
        1_735_689_599,    // year end
        2_147_483_647,    // 2038 (i32 time_t boundary)
        253_402_300_799,  // jiff upper extreme
        -377_705_116_800, // jiff lower extreme (year -9999)
        253_402_300_800,  // one past jiff's upper extreme
        -377_705_116_801, // one past jiff's lower extreme
        86_399,
        86_400,
        i64::MAX,
        i64::MIN,
    ];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..256 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((x % 500_000_000_000) as i64 - 250_000_000_000);
    }
    out
}

#[test]
fn chrono_jiff_numeric_serde_differential() {
    let mut compared = 0_u32;
    let mut mismatches = 0_u32;
    let mut classified_out_of_range = 0_u32;
    for secs in corpus() {
        let c = ChronoStamp(Utc.timestamp_opt(secs, 0).single());
        let j = JiffStamp(Timestamp::from_second(secs).ok());
        match (&c.0, &j.0) {
            (Some(_), Some(_)) => {
                compared += 1;
                let c_json = serde_json::to_string(&c).unwrap();
                let j_json = serde_json::to_string(&j).unwrap();
                if c_json != j_json {
                    mismatches += 1;
                    eprintln!("render mismatch: chrono={c_json} jiff={j_json}");
                }
                // Cross-parse: each engine reads the other's wire form.
                let j_from_c: JiffStamp = serde_json::from_str(&c_json).unwrap();
                let c_from_j: ChronoStamp = serde_json::from_str(&j_json).unwrap();
                if j_from_c.0.map(Timestamp::as_second) != Some(secs)
                    || c_from_j.0.map(|d| d.timestamp()) != Some(secs)
                {
                    mismatches += 1;
                }
            }
            // jiff's window is year +-9999; chrono goes wider. A value only
            // chrono accepts is classified, never silently dropped.
            (Some(_), None) => classified_out_of_range += 1,
            // jiff must never accept a value chrono rejects.
            (None, Some(_)) => mismatches += 1,
            // Both reject: both must render null.
            (None, None) => {
                compared += 1;
                assert_eq!(serde_json::to_string(&c).unwrap(), "null");
                assert_eq!(serde_json::to_string(&j).unwrap(), "null");
            }
        }
    }
    eprintln!(
        "numeric serde differential: compared={compared} mismatches={mismatches} \
         classified_out_of_range={classified_out_of_range}"
    );
    assert!(compared > 256);
    assert_eq!(mismatches, 0, "numeric serde mismatches");
}

#[test]
fn chrono_jiff_ttl_arithmetic_differential() {
    // The stamping helper advances now by the TTL. Compare both engines on
    // a fixed base instant for the TTL values a config can carry.
    let base_secs = 1_797_950_000_i64;
    let ttls = [
        0_i64,
        1,
        -1,
        59,
        60,
        3600,
        86_400,
        604_800,
        31_557_600,
        3_155_760_000,
    ];
    let mut compared = 0_u32;
    let mut mismatches = 0_u32;
    let base_c = Utc.timestamp_opt(base_secs, 0).single().unwrap();
    let base_j = Timestamp::from_second(base_secs).unwrap();
    for ttl in ttls {
        let c = base_c + chrono::Duration::seconds(ttl);
        let j = base_j
            .saturating_add(jiff::Span::new().seconds(ttl))
            .unwrap_or(jiff::Timestamp::MAX);
        if let (Some(c), Some(j)) = (Timestamp::new(c.timestamp(), 0).ok(), Some(j)) {
            compared += 1;
            if c.as_second() != j.as_second() {
                mismatches += 1;
            }
        }
    }
    eprintln!("ttl arithmetic differential: compared={compared} mismatches={mismatches}");
    assert_eq!(mismatches, 0, "ttl arithmetic mismatches");
    assert!(compared >= 10);
}

#[test]
fn chrono_jiff_token_payload_shape() {
    // End to end: the jiff-typed claims must serialize to numeric seconds,
    // the form jsonwebtoken validates and the chrono arm writes.
    let service = JwtService::new(JwtConfig {
        secret: "dualrun-secret-key-123".to_string(),
        ..Default::default()
    });
    let exp = Timestamp::now()
        .saturating_add(jiff::Span::new().seconds(3600))
        .unwrap_or(Timestamp::MAX);
    let iat = Timestamp::now();
    let token = service
        .encode_standard(StandardClaims {
            sub: Some("user-1".to_string()),
            iss: Some("dualrun".to_string()),
            exp: Some(exp),
            iat: Some(iat),
            ..Default::default()
        })
        .unwrap();
    let value: serde_json::Value = service.decode(&token).unwrap();
    assert!(value["exp"].is_number(), "exp must be numeric seconds");
    assert!(value["iat"].is_number(), "iat must be numeric seconds");
    // And the same claims type reads its own token back.
    let back: StandardClaims = service.decode(&token).unwrap();
    assert_eq!(back.exp.map(Timestamp::as_second), Some(exp.as_second()));
    assert_eq!(back.iat.map(Timestamp::as_second), Some(iat.as_second()));
}
