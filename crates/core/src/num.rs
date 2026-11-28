// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A JSON number that writes the way R1's writer does.
//!
//! R1 stores every number as a double and prints it the shortest way that
//! reads back the same, with no fraction on whole numbers: `5000`, not
//! `5000.0`, and `29140.5` as is. Record files are rewritten unchanged only
//! if this crate prints numbers the same way, so every numeric field in the
//! schemas is a [`Num`].

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A double that serialises without a trailing `.0` on whole values.
#[derive(Clone, Copy, Debug, Default, PartialEq, PartialOrd)]
pub struct Num(pub f64);

/// Whole values below this print as integers, as in R1's writer.
const INTEGER_LIMIT: f64 = 1e21;

impl Num {
    /// The value as a double.
    pub fn get(self) -> f64 {
        self.0
    }

    /// The value as a whole number, when it is one and fits.
    pub fn as_u64(self) -> Option<u64> {
        let v = self.0;
        (v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v <= u64::MAX as f64).then_some(v as u64)
    }
}

impl From<f64> for Num {
    fn from(value: f64) -> Self {
        Num(value)
    }
}

impl From<u64> for Num {
    fn from(value: u64) -> Self {
        Num(value as f64)
    }
}

impl From<u32> for Num {
    fn from(value: u32) -> Self {
        Num(f64::from(value))
    }
}

impl From<usize> for Num {
    fn from(value: usize) -> Self {
        Num(value as f64)
    }
}

impl fmt::Display for Num {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        if v.fract() == 0.0 && v.abs() < INTEGER_LIMIT {
            write!(f, "{}", v as i128)
        } else {
            write!(f, "{v}")
        }
    }
}

impl Serialize for Num {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let v = self.0;
        if !v.is_finite() {
            // R1's writer prints NaN and infinities as null.
            return serializer.serialize_none();
        }
        if v.fract() == 0.0 && v.abs() < INTEGER_LIMIT {
            // `u64::MAX as f64` is 2^64, which does not fit: strictly below.
            if v >= 0.0 && v < u64::MAX as f64 {
                return serializer.serialize_u64(v as u64);
            }
            if v < 0.0 && v >= i64::MIN as f64 {
                return serializer.serialize_i64(v as i64);
            }
            // Whole numbers past the integer types keep their value as a
            // float (R1 prints the digits; the number read back is equal).
        }
        serializer.serialize_f64(v)
    }
}

impl<'de> Deserialize<'de> for Num {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        f64::deserialize(deserializer).map(Num)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_numbers_have_no_fraction() {
        assert_eq!(serde_json::to_string(&Num(5000.0)).unwrap(), "5000");
        assert_eq!(serde_json::to_string(&Num(-3.0)).unwrap(), "-3");
        assert_eq!(serde_json::to_string(&Num(0.0)).unwrap(), "0");
    }

    #[test]
    fn whole_numbers_past_the_integer_types_keep_their_value() {
        for v in [1e20, 18446744073709551616.0, -1e20, 9.2e18, -9.3e18] {
            let text = serde_json::to_string(&Num(v)).unwrap();
            let back: Num = serde_json::from_str(&text).unwrap();
            assert_eq!(back.0, v, "{text}");
            let via_value = serde_json::to_value(Num(v)).unwrap().to_string();
            assert_eq!(serde_json::from_str::<Num>(&via_value).unwrap().0, v, "{via_value}");
        }
    }

    #[test]
    fn fractions_print_shortest() {
        assert_eq!(serde_json::to_string(&Num(29140.5)).unwrap(), "29140.5");
        assert_eq!(serde_json::to_string(&Num(2.08821755)).unwrap(), "2.08821755");
        assert_eq!(serde_json::to_string(&Num(0.1 + 0.2)).unwrap(), "0.30000000000000004");
    }

    #[test]
    fn reads_integers_and_doubles() {
        let n: Num = serde_json::from_str("7").unwrap();
        assert_eq!(n.as_u64(), Some(7));
        let n: Num = serde_json::from_str("0.5").unwrap();
        assert_eq!(n.as_u64(), None);
    }
}
