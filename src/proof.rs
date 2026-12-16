// SPDX-License-Identifier: Apache-2.0

//! The proof types of the log
//!
//! One Multiproof of the log carries a purpose and a family. The purpose
//! says what the container authorizes: an update event, or the publication
//! of a new key. The family says what the proof material is: a signature
//! over a derived challenge, or a framed MPC-in-the-head proof. Both types
//! carry the generic bounds that the [`Multiproof`] container names, so
//! they ride its wire, its serde forms, and its multibase string form.

use multi_trait::{EncodeInto, TryDecodeFrom};
use serde::de::{Deserializer, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// the authorization purpose of one Multiproof of the log
///
/// The wire id of `EventAuthorization` is `0`, and the wire id of
/// `KeyPublication` is `1`. Any other id rejects at decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// event authorization: the container authorizes one proposed entry
    EventAuthorization,
    /// key publication: the container publishes one new key
    KeyPublication,
}

impl Purpose {
    /// the wire id of the purpose
    #[must_use]
    pub const fn as_u64(&self) -> u64 {
        match self {
            Self::EventAuthorization => 0,
            Self::KeyPublication => 1,
        }
    }

    /// the canonical name of the purpose, for the serde string form
    #[must_use]
    pub const fn as_name(&self) -> &'static str {
        match self {
            Self::EventAuthorization => "event-authorization",
            Self::KeyPublication => "key-publication",
        }
    }

    /// the purpose of one canonical name
    ///
    /// # Errors
    ///
    /// Any name outside the two names of the set rejects.
    pub fn try_from_name(name: &str) -> Result<Self, InvalidTypeError> {
        match name {
            "event-authorization" => Ok(Self::EventAuthorization),
            "key-publication" => Ok(Self::KeyPublication),
            other => Err(InvalidTypeError {
                kind: "purpose",
                name: other.to_owned(),
            }),
        }
    }
}

impl EncodeInto for Purpose {
    fn encode_into(&self) -> Vec<u8> {
        self.as_u64().encode_into()
    }
}

impl<'a> TryDecodeFrom<'a> for Purpose {
    type Error = multi_trait::Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let (id, rest) = u64::try_decode_from(bytes)?;
        match id {
            0 => Ok((Self::EventAuthorization, rest)),
            1 => Ok((Self::KeyPublication, rest)),
            other => Err(multi_trait::Error::InvalidEncoding {
                reason: format!("purpose wire id {other} is outside the set"),
            }),
        }
    }
}

impl fmt::Display for Purpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_name())
    }
}

impl FromStr for Purpose {
    type Err = InvalidTypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from_name(s)
    }
}

impl Serialize for Purpose {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.as_name())
        } else {
            serializer.serialize_bytes(&self.encode_into())
        }
    }
}

impl<'de> Deserialize<'de> for Purpose {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PurposeVisitor;

        impl<'de> Visitor<'de> for PurposeVisitor {
            type Value = Purpose;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a purpose name or the purpose wire bytes")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Purpose, E> {
                Purpose::try_from_name(value).map_err(E::custom)
            }

            fn visit_bytes<E: serde::de::Error>(self, value: &[u8]) -> Result<Purpose, E> {
                let (purpose, rest) = Purpose::try_decode_from(value).map_err(E::custom)?;
                if !rest.is_empty() {
                    return Err(E::custom("trailing octets follow the wire bytes"));
                }
                Ok(purpose)
            }

            fn visit_byte_buf<E: serde::de::Error>(self, value: Vec<u8>) -> Result<Purpose, E> {
                self.visit_bytes(&value)
            }
        }

        deserializer.deserialize_any(PurposeVisitor)
    }
}

/// the proof family of one Multiproof of the log
///
/// The wire id of `Signature` is `0`, and the wire id of `Mpcith` is `1`.
/// Any other id rejects at decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// a signature over a challenge that the run derives
    Signature,
    /// a framed MPC-in-the-head proof over a circuit
    Mpcith,
}

impl Family {
    /// the wire id of the family
    #[must_use]
    pub const fn as_u64(&self) -> u64 {
        match self {
            Self::Signature => 0,
            Self::Mpcith => 1,
        }
    }

    /// the canonical name of the family, for the serde string form
    #[must_use]
    pub const fn as_name(&self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::Mpcith => "mpcith",
        }
    }

    /// the family of one canonical name
    ///
    /// # Errors
    ///
    /// Any name outside the two names of the set rejects.
    pub fn try_from_name(name: &str) -> Result<Self, InvalidTypeError> {
        match name {
            "signature" => Ok(Self::Signature),
            "mpcith" => Ok(Self::Mpcith),
            other => Err(InvalidTypeError {
                kind: "family",
                name: other.to_owned(),
            }),
        }
    }
}

impl EncodeInto for Family {
    fn encode_into(&self) -> Vec<u8> {
        self.as_u64().encode_into()
    }
}

impl<'a> TryDecodeFrom<'a> for Family {
    type Error = multi_trait::Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let (id, rest) = u64::try_decode_from(bytes)?;
        match id {
            0 => Ok((Self::Signature, rest)),
            1 => Ok((Self::Mpcith, rest)),
            other => Err(multi_trait::Error::InvalidEncoding {
                reason: format!("family wire id {other} is outside the set"),
            }),
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_name())
    }
}

impl FromStr for Family {
    type Err = InvalidTypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from_name(s)
    }
}

impl Serialize for Family {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.as_name())
        } else {
            serializer.serialize_bytes(&self.encode_into())
        }
    }
}

impl<'de> Deserialize<'de> for Family {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FamilyVisitor;

        impl<'de> Visitor<'de> for FamilyVisitor {
            type Value = Family;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a family name or the family wire bytes")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Family, E> {
                Family::try_from_name(value).map_err(E::custom)
            }

            fn visit_bytes<E: serde::de::Error>(self, value: &[u8]) -> Result<Family, E> {
                let (family, rest) = Family::try_decode_from(value).map_err(E::custom)?;
                if !rest.is_empty() {
                    return Err(E::custom("trailing octets follow the wire bytes"));
                }
                Ok(family)
            }

            fn visit_byte_buf<E: serde::de::Error>(self, value: Vec<u8>) -> Result<Family, E> {
                self.visit_bytes(&value)
            }
        }

        deserializer.deserialize_any(FamilyVisitor)
    }
}

/// error of an unknown purpose or family name
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {kind} name {name:?}")]
pub struct InvalidTypeError {
    /// the type whose name rejected: `purpose` or `family`
    kind: &'static str,
    /// the rejected name
    name: String,
}

impl InvalidTypeError {
    /// the type whose name rejected: `purpose` or `family`
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        self.kind
    }

    /// the rejected name
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// a Multiproof of the log
pub type Multiproof = multi_proof::Multiproof<Purpose, Family>;

#[cfg(test)]
mod tests {
    use super::{Family, InvalidTypeError, Multiproof, Purpose};
    use multi_proof::Role;
    use multi_trait::{EncodeInto, TryDecodeFrom};
    use multi_transcript::Command;

    /// the wire bytes of one prover container over a signed challenge
    fn prover_wire() -> Vec<u8> {
        multi_proof::Builder::new(Purpose::EventAuthorization, Family::Signature)
            .role(Role::Prover)
            .public_values(vec![
                multi_proof::PublicValue::Bytes(b"entry".to_vec()),
                multi_proof::PublicValue::Bytes(b"sign-message".to_vec()),
                multi_proof::PublicValue::Bytes(vec![0x40]),
                multi_proof::PublicValue::Bytes(vec![0x07; 16]),
            ])
            .transcript(vec![
                Command::Push(multi_transcript::ValueIndex::new(0)),
                Command::Push(multi_transcript::ValueIndex::new(1)),
                Command::Absorb,
                Command::Push(multi_transcript::ValueIndex::new(1)),
                Command::Push(multi_transcript::ValueIndex::new(2)),
                Command::Squeeze,
                Command::Push(multi_transcript::ValueIndex::new(3)),
                Command::Sign,
            ])
            .try_build()
            .unwrap()
            .encode()
    }

    #[test]
    fn test_purpose_wire_round_trip() {
        for (purpose, id) in [
            (Purpose::EventAuthorization, 0u64),
            (Purpose::KeyPublication, 1),
        ] {
            assert_eq!(purpose.encode_into(), vec![u8::try_from(id).unwrap()]);
            let wire = purpose.encode_into();
            let (decoded, rest) = Purpose::try_decode_from(&wire).unwrap();
            assert_eq!(decoded, purpose);
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn test_purpose_wire_rejects() {
        // the wire value 2 sits under the rejection: the decode read the
        // varuint before it named the purpose unknown
        assert!(
            Purpose::try_decode_from([2u8].as_slice()).is_err(),
            "the unknown purpose rejects"
        );
        let (value, _) = u64::try_decode_from([2u8].as_slice()).unwrap();
        assert_eq!(value, 2);
    }

    #[test]
    fn test_family_wire_round_trip() {
        for (family, id) in [(Family::Signature, 0u64), (Family::Mpcith, 1)] {
            assert_eq!(family.encode_into(), vec![u8::try_from(id).unwrap()]);
            let wire = family.encode_into();
            let (decoded, rest) = Family::try_decode_from(&wire).unwrap();
            assert_eq!(decoded, family);
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn test_names_reject() {
        assert_eq!(
            Purpose::try_from_name("presentation").unwrap_err(),
            InvalidTypeError {
                kind: "purpose",
                name: "presentation".to_owned(),
            }
        );
        let err = Family::try_from_name("kem").unwrap_err();
        assert_eq!(err.kind(), "family");
        assert_eq!(err.name(), "kem");
    }

    #[test]
    fn test_container_wire_carries_purpose_and_family() {
        let bytes = prover_wire();
        let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded.purpose(), &Purpose::EventAuthorization);
        assert_eq!(decoded.family(), &Family::Signature);
    }
}
