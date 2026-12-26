// SPDX-License-Identifier: Apache-2.0
/// Trait for calculating Lipmaa numbers for unsigned integers
pub trait Lipmaa {
    /// Tests if this is a number with a long lipmaa backlink
    fn is_lipmaa(&self) -> bool;
    /// Returns the lipmaa number
    fn lipmaa(&self) -> Self;
    /// Returns the greatest number in this number's certificate set
    fn node_z(&self) -> Self;
}

impl Lipmaa for u64 {
    fn is_lipmaa(&self) -> bool {
        if *self == 0 {
            return false;
        }
        self.lipmaa() + 1 != *self
    }

    fn lipmaa(&self) -> Self {
        if *self == 0 {
            return *self;
        }
        let mut m = 1;
        let mut po3 = 3;
        while m < *self {
            po3 *= 3;
            m = (po3 - 1) / 2;
        }
        po3 /= 3;
        if m != *self {
            let mut x = *self;
            while x != 0 {
                m = (po3 - 1) / 2;
                po3 /= 3;
                x %= m;
            }
            if m != po3 {
                po3 = m;
            }
        }
        *self - po3
    }

    fn node_z(&self) -> Self {
        let mut m = 1;
        let mut po3 = 3;
        while m < *self {
            po3 *= 3;
            m = (po3 - 1) / 2;
        }
        po3 / 2
    }
}

/// the lipmaa backlink of one unsigned value, in checked arithmetic
///
/// The mirror of [`Lipmaa::lipmaa`], whose certificate walk carries the
/// checked forms of its multiply and its subtract: the walk of a value
/// whose powers of three reach beyond the `u64` range carries no
/// backlink, and the chain rules reject the value before any link
/// computation runs.
#[must_use]
pub fn checked_lipmaa(value: u64) -> Option<u64> {
    if value == 0 {
        return Some(0);
    }
    let mut m: u64 = 1;
    let mut po3: u64 = 3;
    while m < value {
        po3 = po3.checked_mul(3)?;
        m = po3.checked_sub(1)? / 2;
    }
    po3 /= 3;
    if m != value {
        let mut x = value;
        while x != 0 {
            m = po3.checked_sub(1)? / 2;
            if m == 0 {
                return None;
            }
            po3 /= 3;
            x %= m;
        }
        if m != po3 {
            po3 = m;
        }
    }
    value.checked_sub(po3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_lipmaa_mirrors_the_walk_inside_the_range() {
        for value in 0..=1000u64 {
            assert_eq!(
                checked_lipmaa(value),
                Some(value.lipmaa()),
                "the checked walk mirrors the walk at {value}"
            );
        }
    }

    #[test]
    fn checked_lipmaa_rejects_the_walk_above_the_range() {
        assert_eq!(checked_lipmaa(u64::MAX), None, "the walk rejects the top");
        // the walk of the range carries the highest power of three the
        // u64 holds, and the value above its certificate rejects
        assert_eq!(checked_lipmaa(1), Some(0), "the walk carries one");
    }

    #[test]
    fn valid_zero() {
        0.is_lipmaa();
    }

    #[test]
    fn lipmaa_one() {
        assert!(!0.is_lipmaa());
    }

    #[test]
    fn lipmaa_four() {
        assert!(4.is_lipmaa());
    }
}
