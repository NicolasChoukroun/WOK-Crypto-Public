use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};

/// One WOK is 100 000 000 atomic units. The chain never does floating point: every amount on the
/// wire is a `u64` of these units, and the UI is the only place that inserts a decimal point.
pub const UNIT: u64 = 100_000_000;
pub const DECIMALS: u32 = 8;
pub const MAX_SUPPLY: u64 = 1_000_000_000 * UNIT;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Amount(pub u64);

impl Amount {
    pub const ZERO: Amount = Amount(0);

    pub const fn from_wok(wok: u64) -> Self {
        Amount(wok * UNIT)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub fn checked_add(self, other: Amount) -> Result<Amount> {
        self.0.checked_add(other.0).map(Amount).ok_or(Error::Overflow)
    }

    pub fn checked_sub(self, other: Amount) -> Result<Amount> {
        self.0.checked_sub(other.0).map(Amount).ok_or(Error::InsufficientInputs)
    }

    pub fn checked_mul(self, k: u64) -> Result<Amount> {
        self.0.checked_mul(k).map(Amount).ok_or(Error::Overflow)
    }

    /// `ceil(self * num / den)` without overflowing: used for fee rates.
    pub fn ceil_mul_div(self, num: u64, den: u64) -> Result<Amount> {
        if den == 0 {
            return Err(Error::Overflow);
        }
        let a = (self.0 as u128) * (num as u128);
        let out = a.div_ceil(den as u128);
        if out > u64::MAX as u128 {
            return Err(Error::Overflow);
        }
        Ok(Amount(out as u64))
    }

    /// Parse `12`, `12.5`, `0.00000001 WOK`, `1 234,56` (spaces and comma accepted, because users
    /// type what their keyboard and locale give them).
    pub fn parse(text: &str) -> Result<Amount> {
        let cleaned: String = text
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '_' && *c != '\u{202f}' && *c != '\u{a0}')
            .collect();
        let cleaned = cleaned
            .trim_end_matches("WOK")
            .trim_end_matches("wok")
            .replace(',', ".");
        if cleaned.is_empty() {
            return Err(Error::Invalid("empty amount".into()));
        }
        if cleaned.starts_with('-') {
            return Err(Error::AmountRange);
        }
        let (int_part, frac_part) = match cleaned.split_once('.') {
            Some((i, f)) => (i, f),
            None => (cleaned.as_str(), ""),
        };
        if frac_part.len() > DECIMALS as usize {
            return Err(Error::AmountRange);
        }
        if !int_part.chars().all(|c| c.is_ascii_digit()) || !frac_part.chars().all(|c| c.is_ascii_digit()) {
            return Err(Error::Invalid(format!("'{text}' is not a number")));
        }
        let int: u64 = if int_part.is_empty() { 0 } else { int_part.parse().map_err(|_| Error::AmountRange)? };
        let mut frac: u64 = if frac_part.is_empty() { 0 } else { frac_part.parse().map_err(|_| Error::AmountRange)? };
        for _ in frac_part.len()..DECIMALS as usize {
            frac *= 10;
        }
        let total = int.checked_mul(UNIT).and_then(|v| v.checked_add(frac)).ok_or(Error::AmountRange)?;
        Ok(Amount(total))
    }

    /// `1234.50000000` — eight decimals, for the chain and for copying.
    pub fn to_exact_string(self) -> String {
        format!("{}.{:08}", self.0 / UNIT, self.0 % UNIT)
    }

    /// `1 234.5` — grouped integer part, at most eight decimals, trailing zeros trimmed. The
    /// thin space is what the interface uses; it never appears on the wire.
    pub fn to_display(self) -> String {
        let whole = (self.0 / UNIT).to_string();
        let mut grouped = String::with_capacity(whole.len() + whole.len() / 3);
        for (i, c) in whole.chars().enumerate() {
            if i > 0 && (whole.len() - i).is_multiple_of(3) {
                grouped.push('\u{202f}');
            }
            grouped.push(c);
        }
        let frac = self.0 % UNIT;
        if frac == 0 {
            return grouped;
        }
        let mut f = format!("{frac:08}");
        while f.ends_with('0') {
            f.pop();
        }
        format!("{grouped}.{f}")
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} WOK", self.to_display())
    }
}

impl FromStr for Amount {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Amount::parse(s)
    }
}

impl std::ops::Add for Amount {
    type Output = Amount;
    fn add(self, rhs: Self) -> Self::Output {
        Amount(self.0.saturating_add(rhs.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_print() {
        assert_eq!(Amount::parse("1").unwrap().raw(), UNIT);
        assert_eq!(Amount::parse("0.00000001").unwrap().raw(), 1);
        assert_eq!(Amount::parse("1,5 WOK").unwrap().raw(), 150_000_000);
        assert_eq!(Amount::parse("1 234.50").unwrap().raw(), 123_450_000_000);
        assert_eq!(Amount::parse("0.000000001").unwrap_err(), Error::AmountRange);
        assert_eq!(Amount::parse("-1").unwrap_err(), Error::AmountRange);
        assert_eq!(Amount::parse("abc").unwrap_err().to_string().contains("not a number"), true);
        assert_eq!(Amount::from_wok(1234).to_display(), "1\u{202f}234");
        assert_eq!(Amount::parse("1234.5").unwrap().to_display(), "1\u{202f}234.5");
        assert_eq!(Amount::from_wok(1).to_exact_string(), "1.00000000");
    }

    #[test]
    fn fee_rounds_up() {
        // 0.05 % of 1 WOK is 50 000 units; of 1 unit it must still round up to 1.
        assert_eq!(Amount::from_wok(1).ceil_mul_div(5, 10_000).unwrap().raw(), 50_000);
        assert_eq!(Amount(1).ceil_mul_div(5, 10_000).unwrap().raw(), 1);
    }
}
