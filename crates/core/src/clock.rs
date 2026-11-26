// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Time and run-ID randomness, injectable so tests snapshot stable output.

use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Milliseconds since the Unix epoch, and a 64-bit random source.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
    fn random_u64(&self) -> u64;
}

/// The real clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
    }
    fn random_u64(&self) -> u64 {
        rand::random()
    }
}

/// A clock that only moves when told to, with a counting random source.
#[derive(Debug)]
pub struct FixedClock {
    ms: AtomicI64,
    next: Mutex<u64>,
}

impl FixedClock {
    pub fn new(ms: i64) -> Self {
        FixedClock { ms: AtomicI64::new(ms), next: Mutex::new(1) }
    }
    pub fn set(&self, ms: i64) {
        self.ms.store(ms, Ordering::SeqCst);
    }
    pub fn advance(&self, ms: i64) {
        self.ms.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.ms.load(Ordering::SeqCst)
    }
    fn random_u64(&self) -> u64 {
        let mut n = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let v = *n;
        *n += 1;
        v
    }
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`, as R1's `toISOString`.
pub fn iso_from_ms(ms: i64) -> String {
    let dt = OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.millisecond()
    )
}

/// Parses an RFC 3339 timestamp to epoch milliseconds.
pub fn ms_from_iso(s: &str) -> Option<i64> {
    OffsetDateTime::parse(s, &Rfc3339).ok().map(|dt| (dt.unix_timestamp_nanos() / 1_000_000) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_round_trip() {
        let ms = 1_778_104_016_471;
        let s = iso_from_ms(ms);
        assert_eq!(s, "2026-05-06T21:46:56.471Z");
        assert_eq!(ms_from_iso(&s), Some(ms));
    }
}
