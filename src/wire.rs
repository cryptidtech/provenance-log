// SPDX-License-Identifier: Apache-2.0

//! The wire form of the crate's wire types
//!
//! The crate carries two wire forms for [`Entry`], [the op](crate::Op),
//! [the value](crate::Value), [the binding](crate::LockBinding), and
//! [`Log`]: the multiformats form of the sigil frames behind the
//! `multiformats` feature, and the sealed VBARE form behind the `vbare`
//! feature. [The wire form](crate::wire::WireForm) names the two, and a
//! build carries the variants its features enable.
//!
//! The form record rides the value: a decoded entry or log carries the
//! form its bytes used, and a built entry carries the form its build
//! chose. The wire itself carries no form record, so one wire form
//! decodes in every build that enables it, and the address, the lock
//! containers, and the proof challenges hash the bytes of the form.
//!
//! [`Entry`]: crate::Entry
//! [`Log`]: crate::Log

#[cfg(any(feature = "multiformats", feature = "vbare"))]
use multi_hash::Multihash;
use multi_key::Multikey;
#[cfg(feature = "multiformats")]
use multi_trait::EncodeInto as _;
#[cfg(all(feature = "multiformats", feature = "serde"))]
use multi_trait::TryDecodeFrom as _;
#[cfg(any(feature = "multiformats", feature = "vbare"))]
use multi_vlad::Vlad;

#[cfg(any(feature = "multiformats", feature = "vbare"))]
use crate::proof::Multiproof;

use crate::error::Error;

/// The wire form of the crate's wire types
///
/// A build carries the variants its features enable. The default form of
/// a build is [`DEFAULT_WIRE_FORM`].
#[cfg(any(feature = "multiformats", feature = "vbare"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WireForm {
    /// The multiformats wire form: the sigil frames of the wire types,
    /// behind the `multiformats` feature
    #[cfg(feature = "multiformats")]
    Multiformats,
    /// The sealed VBARE wire form: the sealed schema messages of the
    /// wire types, behind the `vbare` feature
    #[cfg(feature = "vbare")]
    Vbare,
}

#[cfg(any(feature = "multiformats", feature = "vbare"))]
impl Default for WireForm {
    fn default() -> Self {
        DEFAULT_WIRE_FORM
    }
}

/// The wire form a build encodes by default
///
/// A build that enables the `multiformats` feature defaults to the
/// multiformats form; the known-answer vectors of the crate pin its
/// bytes, so the both-forms build keeps them under the default. A build
/// that enables the `vbare` feature alone defaults to the sealed form.
#[cfg(any(feature = "multiformats", feature = "vbare"))]
pub const DEFAULT_WIRE_FORM: WireForm = {
    #[cfg(feature = "multiformats")]
    {
        WireForm::Multiformats
    }
    #[cfg(not(feature = "multiformats"))]
    {
        WireForm::Vbare
    }
};

/// The sealed-message header, which the first byte pair of an encoded
/// value carries in the sealed form
///
/// The multiformats frames open with the sigil varuint, whose first byte
/// carries the multiformats continuation bit set, and the sealed
/// messages open with the little-endian schema version, whose first two
/// bytes are `0x01 0x00`. The pair distinguishes the forms in a
/// both-forms build: every multiformats sigil code of the crate is
/// `0x1209` and `0x1208`, whose varuint bytes carry the continuation bit
/// set, and the sealed header carries none.
#[cfg(feature = "vbare")]
#[must_use]
pub(crate) fn is_sealed_header(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x01 && bytes[1] == 0x00
}

#[cfg(any(feature = "multiformats", feature = "vbare"))]
impl WireForm {
    /// the name of the form, for the run reports and the errors
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            #[cfg(feature = "multiformats")]
            Self::Multiformats => "multiformats",
            #[cfg(feature = "vbare")]
            Self::Vbare => "vbare",
        }
    }

    /// the frame bytes of one entry or log link, in the form
    ///
    /// The multiformats form frames the multihash with its multiformats
    /// bytes, and the sealed form frames it with its sealed message.
    #[must_use]
    #[cfg(any(feature = "multiformats", feature = "vbare"))]
    pub(crate) fn link_bytes(self, link: &Multihash) -> Vec<u8> {
        match self {
            #[cfg(feature = "multiformats")]
            Self::Multiformats => Vec::from(link),
            #[cfg(feature = "vbare")]
            Self::Vbare => ::multi_util::serde::vbare::VbareValue::seal(link),
        }
    }

    /// the null link of the form: the frame bytes of the null multihash
    #[must_use]
    #[cfg(any(feature = "multiformats", feature = "vbare"))]
    pub(crate) fn null_link(self) -> Vec<u8> {
        self.link_bytes(&Multihash::default())
    }

    /// the multihash of one link frame, and the bytes after it
    ///
    /// The multiformats frame decodes sequentially, and the sealed frame
    /// carries exactly one sealed message. The readable serializer of
    /// the serde forms reads the ride links alone.
    ///
    /// # Errors
    ///
    /// Reports the wire rejection of the form for a frame that decodes
    /// no multihash of the form.
    #[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
    pub(crate) fn parse_link(self, bytes: &[u8]) -> Result<(Multihash, &[u8]), Error> {
        match self {
            #[cfg(feature = "multiformats")]
            Self::Multiformats => Ok(Multihash::try_decode_from(bytes)?),
            #[cfg(feature = "vbare")]
            Self::Vbare => {
                let multihash = <Multihash as ::multi_util::serde::vbare::VbareValue>::open(bytes)?;
                Ok((multihash, &[]))
            }
        }
    }

    /// the canonical byte form of the VLAD, in the form
    #[must_use]
    #[cfg(any(feature = "multiformats", feature = "vbare"))]
    pub(crate) fn vlad_bytes(self, vlad: &Vlad) -> Vec<u8> {
        match self {
            #[cfg(feature = "multiformats")]
            Self::Multiformats => vlad.encode_into(),
            #[cfg(feature = "vbare")]
            Self::Vbare => ::multi_util::serde::vbare::VbareValue::seal(vlad),
        }
    }

    /// the canonical wire of one container, in the form
    ///
    /// The multiformats form carries the multiformats frame of the
    /// container, and the sealed form carries the sealed message of the
    /// container schema. The run paths of a log route this method with
    /// the form of the entry the run processes, so the bytes of one
    /// container hash the form of the log that carries it.
    ///
    /// # Errors
    ///
    /// Reports the container error of the sealed form for a container
    /// whose instructions the sealed schema of the build carries no union
    /// member of.
    #[cfg(any(feature = "multiformats", feature = "vbare"))]
    pub fn container_wire(self, container: &Multiproof) -> Result<Vec<u8>, Error> {
        match self {
            #[cfg(feature = "multiformats")]
            Self::Multiformats => Ok(container.encode()),
            #[cfg(feature = "vbare")]
            Self::Vbare => Ok(container.seal()?),
        }
    }

    /// the message bytes of the VLAD that commits one container, in the
    /// form
    ///
    /// The front of the message is the sigil header the container-form
    /// check of the VLAD reads in every form, and the container of the
    /// form rides behind it: the multiformats form writes the container
    /// frame itself, whose front is the same header, and the sealed form
    /// rides its sealed message behind the same header. The verify paths
    /// of a genesis log route this method with the form of the decoded
    /// entry, so the combined-signature check binds the message bytes of
    /// the log's form.
    ///
    /// # Errors
    ///
    /// Reports the container error of the sealed form for a container
    /// whose instructions the sealed schema of the build carries no union
    /// member of.
    #[cfg(any(feature = "multiformats", feature = "vbare"))]
    pub fn vlad_message(self, container: &Multiproof) -> Result<Vec<u8>, Error> {
        match self {
            #[cfg(feature = "multiformats")]
            Self::Multiformats => Ok(container.encode()),
            #[cfg(feature = "vbare")]
            Self::Vbare => Ok(multi_vlad::container(&container.seal()?)),
        }
    }

    /// the handle bytes of one public key, in the form
    ///
    /// The multiformats form carries the multiformats key bytes, and
    /// the sealed form carries the sealed message of the key. The
    /// decode of the key accepts either byte form.
    #[must_use]
    #[cfg(any(feature = "multiformats", feature = "vbare"))]
    pub fn key_bytes(self, key: &Multikey) -> Vec<u8> {
        match self {
            #[cfg(feature = "multiformats")]
            Self::Multiformats => Vec::from(key),
            #[cfg(feature = "vbare")]
            Self::Vbare => <Multikey as ::multi_util::serde::vbare::VbareValue>::seal(key),
        }
    }
}

/// the canonical wire of one container, in the form of the build
///
/// The default form of the build is the form one build mints fresh
/// containers in: the ceremony, the fixtures, and the examples mint
/// every container they create in the build's default form. The run
/// paths of a log route [the form](crate::wire::WireForm) of the entry
/// they process instead, so the bytes of one container hash the form of
/// the log that carries it.
///
/// # Errors
///
/// Reports the container error of the sealed form for a container
/// whose instructions the sealed schema of the build carries no union
/// member of.
#[cfg(any(feature = "multiformats", feature = "vbare"))]
pub fn container_wire(container: &Multiproof) -> Result<Vec<u8>, Error> {
    DEFAULT_WIRE_FORM.container_wire(container)
}

/// the message bytes of the VLAD that commits one container, in the
/// form of the build
///
/// The same build-default rule as [the container wire](container_wire)
/// holds: the ceremony mints the message of a fresh VLAD commit in the
/// build's default form, and the verify paths of a genesis log route
/// [the message of the form](crate::wire::WireForm::vlad_message) of the
/// decoded entry instead.
///
/// # Errors
///
/// Reports the container error of the sealed form for a container
/// whose instructions the sealed schema of the build carries no union
/// member of.
#[cfg(any(feature = "multiformats", feature = "vbare"))]
pub fn vlad_message_bytes(container: &Multiproof) -> Result<Vec<u8>, Error> {
    DEFAULT_WIRE_FORM.vlad_message(container)
}

/// the body of one container message behind the sigil front
///
/// The sigil header of a VLAD message is the same five octets in every
/// form, so a message that carries the header returns the bytes behind
/// it, and every other byte sequence is the body itself.
#[cfg(feature = "vbare")]
fn body_behind_sigil_front(bytes: &[u8]) -> Option<&[u8]> {
    use multi_trait::EncodeIntoBuffer as _;

    let mut front = Vec::with_capacity(5);
    u64::from(multi_vlad::CONTAINER_SIGIL).encode_into_buffer(&mut front);
    multi_vlad::CONTAINER_VERSION.encode_into_buffer(&mut front);
    bytes.strip_prefix(front.as_slice())
}

/// the container of one VLAD message, read in the bytes' form
///
/// The sigil front of a message is the same five octets in every form,
/// and the container of the form rides behind it: a build that carries
/// the sealed form reads the sealed body behind the front, and every
/// other byte sequence is a container frame of the bytes' own form.
///
/// # Errors
///
/// Reports the container rejection of the bytes' form.
#[cfg(any(feature = "multiformats", feature = "vbare"))]
pub fn container_from_message(bytes: &[u8]) -> Result<Multiproof, Error> {
    #[cfg(feature = "vbare")]
    if let Some(body) = body_behind_sigil_front(bytes)
        && is_sealed_header(body)
    {
        return Multiproof::open(body).map_err(Error::from);
    }
    container_from_wire(bytes)
}

/// the container of one form's wire bytes, read in the bytes' form
///
/// The sealed bytes open through the sealed reader, and every other byte
/// sequence decodes the multiformats frame, so a build reads the forms
/// it carries: the both-forms build reads the form its bytes carry, and
/// the sealed build rejects the unsealed bytes through the same sealed
/// reader.
///
/// # Errors
///
/// Reports the container rejection of the bytes' form.
#[cfg(any(feature = "multiformats", feature = "vbare"))]
pub(crate) fn container_from_wire(bytes: &[u8]) -> Result<Multiproof, Error> {
    #[cfg(feature = "vbare")]
    if is_sealed_header(bytes) {
        return Multiproof::open(bytes).map_err(Error::from);
    }
    #[cfg(feature = "multiformats")]
    {
        Multiproof::try_from(bytes).map_err(Error::from)
    }
    #[cfg(not(feature = "multiformats"))]
    {
        Multiproof::open(bytes).map_err(Error::from)
    }
}
