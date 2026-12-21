// SPDX-License-Identifier: Apache-2.0

//! The entry of a provenance log
//!
//! An entry is one authenticated state change of the log. The fields sit
//! in the wire in one order: the version, the VLAD, the previous link, the
//! lipmaa link, the sequence number, the operations, the locks, and the
//! proofs.
//!
//! Three canonical encodings serve the runs of the log:
//!
//! - [`Entry::encode_canonical`] is the complete wire, including the
//!   proofs.
//! - [`Entry::encode_without_proof`] drops one named proof from the
//!   proofs map. The `/entry` value is this wire with
//!   [`crate::entry::ENTRY_PROOF_NAME`] dropped.
//! - [`Entry::encode_body`] stops before the proofs section. The
//!   `/ctx/entry/body` value is this wire.
//!
//! The entry address is the 64-octet multihash digest of
//! [`Entry::encode_canonical`]. The previous link and the lipmaa link
//! carry the same address form, and the null link of a genesis entry is
//! the null multihash.
//!
//! The build order of one entry runs at
//! `Builder::try_build`: stage the body, run the prover transcript of
//! each key publication lock, and run the entry-authorization prover
//! transcript over the
//! `/entry` value that includes the publication proofs.

use crate::error::{EntryError, Error};
use crate::key::Key;
use crate::limits::{MAX_LOCKS_PER_ENTRY, MAX_OPS_PER_ENTRY, MAX_PROOF_SIZE, MAX_PROOFS_PER_ENTRY};
use crate::op::Op;
use crate::pairs::Kvp;
use crate::proof::Multiproof;
use crate::provider::PassDetailled;
use crate::transcripts;
use crate::types::{SeqNo, Version};
use core::cmp::Ordering;
use core::fmt;
use multi_base::Base;
use multi_codec::Codec;
use multi_hash::{Builder as MultihashBuilder, Multihash};
use multi_proof::CryptoProvider;
use multi_trait::{EncodeInto, EncodeIntoBuffer, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varbytes};
use multi_vlad::Vlad;
use std::collections::BTreeMap;

/// a base encoded provenance entry
pub type EncodedEntry = BaseEncoded<Entry>;

/// the multicodec sigil for a provenance entry
pub const SIGIL: Codec = Codec::ProvenanceLogEntry;

/// the digest length of the entry address, in octets
pub const ENTRY_ADDRESS_DIGEST_LEN: usize = 64;

/// the complete byte form of the entry address: the multihash prefix
/// octets and the digest
pub const ENTRY_ADDRESS_LEN: usize = 2 + ENTRY_ADDRESS_DIGEST_LEN;

/// the proof name of the entry-authorization proof
pub const ENTRY_PROOF_NAME: &str = "entry";

/// An Entry holds one authenticated state change of a provenance log
///
/// The operations apply to the name-path namespace. The locks hold
/// exactly the containers the entry evaluates: the committed entry
/// authorization, and the leaf lock of each key publication. The
/// proofs map holds the proof data of those runs, named after the reserved
/// node the proof serves.
///
/// The locks of an entry and the proofs of an entry never name keys or
/// handles of the provider, so a complete entry is public data.
#[derive(Clone, Eq, PartialEq)]
pub struct Entry {
    /// the entry wire version
    pub(crate) version: Version,
    /// long lived address for this provenance log
    pub(crate) vlad: Vlad,
    /// the framed multihash bytes of the previous entry address
    pub(crate) prev: Vec<u8>,
    /// lipmaa link provides O(log n) traversal between entries, in the
    /// framed multihash byte form
    pub(crate) lipmaa: Vec<u8>,
    /// sequence numbering of entries
    pub(crate) seqno: SeqNo,
    /// operations on the namespace in this entry
    pub(crate) ops: Vec<Op>,
    /// the containers the entry evaluates, in evaluation order
    pub(crate) locks: Vec<Multiproof>,
    /// the proof data of the evaluated locks, named after the reserved
    /// node each proof serves
    pub(crate) proofs: BTreeMap<String, Vec<u8>>,
    /// the entry address of the complete canonical wire
    pub(crate) address: Multihash,
}

impl CodecInfo for Entry {
    /// Return that we are a ProvenanceEntry object
    fn preferred_codec() -> Codec {
        SIGIL
    }

    /// Return the same
    fn codec(&self) -> Codec {
        Self::preferred_codec()
    }
}

impl EncodingInfo for Entry {
    fn preferred_encoding() -> Base {
        Base::Base16Lower
    }

    fn encoding(&self) -> Base {
        Self::preferred_encoding()
    }
}

impl Ord for Entry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.seqno.cmp(&other.seqno)
    }
}

impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Entry")
            .field("version", &self.version.as_u64())
            .field("seqno", &self.seqno.as_u64())
            .field("ops", &self.ops.len())
            .field("locks", &self.locks.len())
            .field("proofs", &self.proofs.len())
            .finish_non_exhaustive()
    }
}

impl From<Entry> for Vec<u8> {
    fn from(val: Entry) -> Self {
        let mut v = Vec::default();
        val.encode_into_buffer(&mut v);
        v
    }
}

impl EncodeIntoBuffer for Entry {
    fn encode_into_buffer(&self, v: &mut Vec<u8>) {
        self.encode_body_into(v);
        // add in the number of proofs
        wire_count(self.proofs.len()).encode_into_buffer(v);
        // add in the proofs, in ascending name order
        for (name, proof_bytes) in &self.proofs {
            wire_count(name.len()).encode_into_buffer(v);
            v.extend_from_slice(name.as_bytes());
            wire_count(proof_bytes.len()).encode_into_buffer(v);
            v.extend_from_slice(proof_bytes);
        }
    }
}

impl EncodeInto for Entry {
    fn encode_into(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        self.encode_into_buffer(&mut buffer);
        buffer
    }
}

impl TryFrom<&[u8]> for Entry {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let (entry, _) = Self::try_decode_from(bytes)?;
        Ok(entry)
    }
}

impl<'a> TryDecodeFrom<'a> for Entry {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let total = bytes.len();
        // decode the sigil
        let (sigil, ptr) = Codec::try_decode_from(bytes)?;
        if sigil != SIGIL {
            return Err(EntryError::MissingSigil.into());
        }
        // decode the version
        let (version_raw, ptr) = u64::try_decode_from(ptr)?;
        let version = Version::new(version_raw);
        if !version.is_supported() {
            return Err(EntryError::InvalidVersion(version_raw as usize).into());
        }
        // decode the vlad
        let (vlad, ptr) = Vlad::try_decode_from(ptr)?;
        // decode the links and validate their form
        let (prev, ptr) = Multihash::try_decode_from(ptr)?;
        let prev = entry_link(&prev)?;
        let (lipmaa, ptr) = Multihash::try_decode_from(ptr)?;
        let lipmaa = entry_link(&lipmaa)?;
        // decode the seqno
        let (seqno, ptr) = u64::try_decode_from(ptr)?;
        let seqno = SeqNo::new(seqno);
        // decode the number of ops and the ops
        let (num_ops, rest) = u64::try_decode_from(ptr)?;
        let num_ops = wire_len(num_ops, MAX_OPS_PER_ENTRY)
            .map_err(|count| EntryError::TooManyOps(count, MAX_OPS_PER_ENTRY))?;
        let mut ptr = rest;
        let mut ops = Vec::new();
        for _ in 0..num_ops {
            let (op, rest) = Op::try_decode_from(ptr)?;
            ops.push(op);
            ptr = rest;
        }
        // decode the number of lock containers and the containers
        let (num_locks, rest) = u64::try_decode_from(ptr)?;
        let num_locks = wire_len(num_locks, MAX_LOCKS_PER_ENTRY)
            .map_err(|count| EntryError::TooManyLocks(count, MAX_LOCKS_PER_ENTRY))?;
        let mut ptr = rest;
        let mut locks = Vec::new();
        for _ in 0..num_locks {
            // each container rides one length-framed lock: the container
            // decode is strict, so the frame bounds its slice
            let (frame, rest) = Varbytes::try_decode_from(ptr)?;
            let inner = frame.to_inner();
            let (lock, _) = Multiproof::try_decode_from(inner.as_slice())?;
            locks.push(lock);
            ptr = rest;
        }
        // decode the number of proofs and the proofs
        let (num_proofs, rest) = u64::try_decode_from(ptr)?;
        let num_proofs = wire_len(num_proofs, MAX_PROOFS_PER_ENTRY)
            .map_err(|count| EntryError::TooManyProofs(count, MAX_PROOFS_PER_ENTRY))?;
        let mut ptr = rest;
        let mut proofs = BTreeMap::new();
        let mut previous_name: Option<String> = None;
        for _ in 0..num_proofs {
            let (name_bytes, rest) = Varbytes::try_decode_from(ptr)?;
            let name = String::from_utf8(name_bytes.to_inner())?;
            if name.is_empty() {
                return Err(EntryError::InvalidProofName.into());
            }
            if let Some(previous) = previous_name.as_ref()
                && name.as_bytes() <= previous.as_bytes()
            {
                return Err(EntryError::UnorderedProofs.into());
            }
            previous_name = Some(name.clone());
            let (proof_bytes, rest) = Varbytes::try_decode_from(rest)?;
            let proof_bytes = proof_bytes.to_inner();
            if proof_bytes.len() > MAX_PROOF_SIZE {
                return Err(EntryError::ProofTooLarge(proof_bytes.len(), MAX_PROOF_SIZE).into());
            }
            proofs.insert(name, proof_bytes);
            ptr = rest;
        }
        // digest the complete consumed span into the entry address
        let consumed = total - ptr.len();
        let address = entry_address(&bytes[..consumed])?;
        Ok((
            Self {
                version,
                vlad,
                prev,
                lipmaa,
                seqno,
                ops,
                locks,
                proofs,
                address,
            },
            ptr,
        ))
    }
}

/// the varuint count of one capped wire section
///
/// The counts that enter the wire sit at or under the section caps in
/// both wire directions, so the fallback never carries a real section.
fn wire_count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// the section length under one cap, or the count that exceeded it
fn wire_len(count: u64, cap: usize) -> Result<usize, usize> {
    let len = usize::try_from(count).map_err(|_| usize::MAX)?;
    if len > cap {
        return Err(len);
    }
    Ok(len)
}

/// the entry address of canonical entry bytes
///
/// The digest is the 64-octet blake3 output under the default build and
/// the SHA2-512 digest under the `fips` build, so the address carries the
/// two multihash prefix octets and a 64-octet digest, 66 bytes in total.
///
/// # Errors
///
/// Returns the multihash rejection of the builder.
fn entry_address(canonical: &[u8]) -> Result<Multihash, multi_hash::Error> {
    #[cfg(feature = "fips")]
    {
        let mut builder = MultihashBuilder::new(Codec::Sha2512)?;
        builder.update(canonical);
        builder.try_build()
    }
    #[cfg(not(feature = "fips"))]
    {
        let mut builder = MultihashBuilder::new(Codec::Blake3)?;
        builder.update(canonical);
        builder.output_len(ENTRY_ADDRESS_DIGEST_LEN);
        builder.try_build()
    }
}

/// the content address of canonical entry bytes
///
/// The digest covers every field of the entry, including the proofs. The
/// verification of the log recomputes addresses of the links through this
/// rule.
///
/// # Errors
///
/// Returns the multihash rejection of the builder.
pub fn canonical_address(canonical: &[u8]) -> Result<Multihash, Error> {
    Ok(entry_address(canonical)?)
}

/// the entry link form, or a rejection
///
/// A link is either the null link, or the entry address form of
/// [`ENTRY_ADDRESS_LEN`] bytes. The returned vector holds the framed
/// multihash bytes the wire carries.
///
/// # Errors
///
/// Returns [`EntryError::InvalidLink`] for every other byte length.
fn entry_link(multihash: &Multihash) -> Result<Vec<u8>, EntryError> {
    let canonical = Vec::from(multihash);
    if canonical == null_link() || canonical.len() == ENTRY_ADDRESS_LEN {
        return Ok(canonical);
    }
    Err(EntryError::InvalidLink(canonical.len()))
}

/// the byte form of the null link
fn null_link() -> Vec<u8> {
    Vec::from(&Multihash::default())
}

impl Entry {
    /// the complete canonical wire of the entry, including the proofs
    ///
    /// The entry address digests these bytes.
    #[must_use]
    pub fn encode_canonical(&self) -> Vec<u8> {
        self.encode_into()
    }

    /// the canonical wire with one proof dropped from the proofs map
    ///
    /// The `/entry` value of the reserve names is this wire with
    /// [`ENTRY_PROOF_NAME`] dropped, so the entry proof commits to the
    /// publication proofs without committing to itself.
    #[must_use]
    pub fn encode_without_proof(&self, exclude: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        let proofs = self
            .proofs
            .iter()
            .filter(|(name, _)| Some(name.as_str()) != exclude);
        let counts = proofs.clone().count();
        self.encode_body_into(&mut out);
        wire_count(counts).encode_into_buffer(&mut out);
        for (name, proof_bytes) in proofs {
            wire_count(name.len()).encode_into_buffer(&mut out);
            out.extend_from_slice(name.as_bytes());
            wire_count(proof_bytes.len()).encode_into_buffer(&mut out);
            out.extend_from_slice(proof_bytes);
        }
        out
    }

    /// the canonical wire to and including the locks, with no proofs
    /// section
    ///
    /// The `/ctx/entry/body` value is this wire. It carries the version,
    /// the VLAD, the links, the sequence number, the operations, and the
    /// locks.
    #[must_use]
    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_body_into(&mut out);
        out
    }

    /// the body fields into one buffer
    fn encode_body_into(&self, out: &mut Vec<u8>) {
        // add in the entry sigil
        u64::from(SIGIL).encode_into_buffer(out);
        // add in the version
        self.version.as_u64().encode_into_buffer(out);
        // add in the vlad
        self.vlad.encode_into_buffer(out);
        // add in the prev link, the canonical multihash encoding
        out.extend_from_slice(&self.prev);
        // add in the lipmaa link, the canonical multihash encoding
        out.extend_from_slice(&self.lipmaa);
        // add in the seqno
        self.seqno.as_u64().encode_into_buffer(out);
        // add in the number of ops and the ops, in entry order
        wire_count(self.ops.len()).encode_into_buffer(out);
        self.ops.iter().for_each(|op| op.encode_into_buffer(out));
        // add in the number of locks and the framed containers
        wire_count(self.locks.len()).encode_into_buffer(out);
        self.locks.iter().for_each(|lock| {
            let container = lock.encode();
            wire_count(container.len()).encode_into_buffer(out);
            out.extend_from_slice(&container);
        });
    }

    /// the version of the entry
    #[must_use]
    pub const fn version(&self) -> Version {
        self.version
    }

    /// the sequence number of the entry
    #[must_use]
    pub const fn seqno(&self) -> SeqNo {
        self.seqno
    }

    /// the canonical byte form of the VLAD of the log
    #[must_use]
    pub fn vlad_bytes(&self) -> Vec<u8> {
        self.vlad.encode_into()
    }

    /// the wire bytes of the previous link
    ///
    /// The null link of a genesis entry carries the null multihash form.
    #[must_use]
    pub fn prev_bytes(&self) -> &[u8] {
        &self.prev
    }

    /// the wire bytes of the lipmaa link
    #[must_use]
    pub fn lipmaa_bytes(&self) -> &[u8] {
        &self.lipmaa
    }

    /// the operations of the entry, in entry order
    #[must_use]
    pub fn ops(&self) -> &[Op] {
        &self.ops
    }

    /// the containers the entry evaluates, in evaluation order
    #[must_use]
    pub fn locks(&self) -> &[Multiproof] {
        &self.locks
    }

    /// the proof data of one named proof
    #[must_use]
    pub fn proof(&self, name: &str) -> Option<&[u8]> {
        self.proofs.get(name).map(Vec::as_slice)
    }

    /// the named proofs of the entry, in ascending name order
    pub fn proofs(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.proofs
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
    }

    /// the proof names of the entry, in ascending order
    pub fn proof_names(&self) -> impl Iterator<Item = &str> {
        self.proofs.keys().map(String::as_str)
    }

    /// the entry address of the complete canonical wire
    #[must_use]
    pub const fn address(&self) -> &Multihash {
        &self.address
    }

    /// whether the entry is the genesis entry of its log
    ///
    /// The genesis entry carries no previous link and the first sequence
    /// number.
    #[must_use]
    pub fn is_genesis(&self) -> bool {
        self.seqno == SeqNo::FIRST && self.prev == null_link()
    }

    /// one staged entry for the runs of the build
    ///
    /// The staged entry carries the empty proofs map until the build adds
    /// them, and the build recomputes the address when the entry is
    /// complete.
    pub(crate) fn staged(
        version: Version,
        vlad: Vlad,
        prev: Vec<u8>,
        lipmaa: Vec<u8>,
        seqno: SeqNo,
        ops: Vec<Op>,
        locks: Vec<Multiproof>,
    ) -> Self {
        Self {
            version,
            vlad,
            prev,
            lipmaa,
            seqno,
            ops,
            locks,
            proofs: BTreeMap::new(),
            address: Multihash::default(),
        }
    }

    /// add one named proof to a staged entry
    pub(crate) fn insert_proof(&mut self, name: String, proof_bytes: Vec<u8>) {
        self.proofs.insert(name, proof_bytes);
    }

    /// take the fields of a staged entry and seal it with the address
    ///
    /// The address digests the complete canonical wire, including the
    /// proofs.
    pub(crate) fn seal(mut self) -> Result<Self, Error> {
        let canonical = self.encode_canonical();
        self.address = entry_address(&canonical)?;
        Ok(self)
    }
}

/// the canonical build inputs of one entry
///
/// The build runs the prover transcript of the entry-authorization lock
/// at the `/proofs/entry` name, and the prover transcript of each
/// publication lock at the `/proofs/<path>` name of its path. The caller
/// stages the operations first and computes the proposed state with
/// those operations applied, because a publication prover resolves the
/// published key against the proposed state.
#[derive(Clone)]
pub struct BuildInputs {
    /// the authorization lock of the entry
    ///
    /// The build carries it in `locks`, unless `genesis` is set: the VLAD
    /// carries the genesis lock, so a genesis entry does not. The prover
    /// transcript of the lock produces the entry proof.
    pub authorization_lock: Multiproof,
    /// the key handle the authorization prover signs with
    ///
    /// The handle binds the relative name `signer` of the prover
    /// transcript.
    pub authorization_signer: Vec<u8>,
    /// the key publications of the entry, in entry order
    pub publications: Vec<Publication>,
    /// whether the authorization is the genesis lock of the VLAD
    pub genesis: bool,
}

impl fmt::Debug for BuildInputs {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("BuildInputs")
            .field("authorization_carried", &!self.genesis)
            .field("publications", &self.publications.len())
            .field("genesis", &self.genesis)
            .finish_non_exhaustive()
    }
}

/// one key publication of an entry
///
/// A key publication is one operation that stores the published key,
/// together with the leaf lock whose prover transcript produces the
/// publication proof.
#[derive(Clone, Debug)]
pub struct Publication {
    /// the name-path of the published key, for example `/keys/primary`
    pub path: Key,
    /// the leaf lock the publication runs
    pub lock: Multiproof,
    /// the key handle the publication prover signs with
    ///
    /// The handle binds the relative name `signer` of the prover
    /// transcript, and it is the canonical byte form of the published
    /// key.
    pub signer: Vec<u8>,
}

/// Builder for Entry objects
///
/// The builder carries the body fields of the entry. The build order runs
/// in `Builder::try_build`: the build stages the body, runs the prover
/// of each publication, and runs the entry-authorization prover over the
/// `/entry` value that includes the publication proofs.
#[derive(Debug, Default)]
pub struct Builder {
    version: Option<Version>,
    vlad: Option<Vlad>,
    prev: Option<Multihash>,
    lipmaa: Option<Multihash>,
    seqno: Option<SeqNo>,
    ops: Vec<Op>,
}

impl Builder {
    /// Start a builder with the default staged fields
    ///
    /// The VLAD stays required through `Builder::try_build`, every other
    /// field keeps its default: the current version, the null links, the
    /// first sequence number, and no operations.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the wire version of the entry
    #[must_use]
    pub fn with_version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    /// Set the VLAD of the log
    #[must_use]
    pub fn with_vlad(mut self, vlad: &Vlad) -> Self {
        self.vlad = Some(vlad.clone());
        self
    }

    /// Set the previous link
    #[must_use]
    pub fn with_prev(mut self, prev: &Multihash) -> Self {
        self.prev = Some(prev.clone());
        self
    }

    /// Set the lipmaa link
    #[must_use]
    pub fn with_lipmaa(mut self, lipmaa: &Multihash) -> Self {
        self.lipmaa = Some(lipmaa.clone());
        self
    }

    /// Set the sequence number
    #[must_use]
    pub fn with_seqno(mut self, seqno: &SeqNo) -> Self {
        self.seqno = Some(*seqno);
        self
    }

    /// Append one operation, in entry order
    #[must_use]
    pub fn with_op(mut self, op: &Op) -> Self {
        self.ops.push(op.clone());
        self
    }

    /// Set the operations, in entry order
    #[must_use]
    pub fn with_ops(mut self, ops: &[Op]) -> Self {
        self.ops = ops.to_vec();
        self
    }

    /// Build the entry in the canonical build order
    ///
    /// The build stages the body, runs the prover transcript of each
    /// publication lock, and runs the entry-authorization prover
    /// transcript over the entry that carries the
    /// publication proofs. The proofs map of the staged entry fills in
    /// that order, so the `/entry` value the authorization prover absorbs
    /// commits to every publication proof. The build then seals the
    /// complete entry with its address.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::MissingVlad`] when no VLAD is staged, the
    /// entry cap errors when a staged section exceeds its cap, and the
    /// evaluation errors of the prover runs through [`Error::Eval`].
    pub fn try_build<C>(
        self,
        committed: &Kvp,
        proposed: &Kvp,
        provider: &C,
        inputs: &BuildInputs,
    ) -> Result<Entry, Error>
    where
        C: CryptoProvider,
        C::Check: PassDetailled,
    {
        // resolve the staged body fields
        let version = self.version.unwrap_or(Version::CURRENT);
        if !version.is_supported() {
            return Err(EntryError::InvalidVersion(version.as_u64() as usize).into());
        }
        let vlad = self.vlad.ok_or(EntryError::MissingVlad)?;
        let seqno = self.seqno.unwrap_or(SeqNo::FIRST);
        let prev = self.prev.map_or_else(null_link, |link| Vec::from(&link));
        let lipmaa = self.lipmaa.map_or_else(null_link, |link| Vec::from(&link));
        if self.ops.len() > MAX_OPS_PER_ENTRY {
            return Err(EntryError::TooManyOps(self.ops.len(), MAX_OPS_PER_ENTRY).into());
        }
        if inputs.publications.len() > MAX_PROOFS_PER_ENTRY {
            return Err(
                EntryError::TooManyProofs(inputs.publications.len(), MAX_PROOFS_PER_ENTRY).into(),
            );
        }
        // stage the locks: the authorization, then the publication leaves
        let mut locks: Vec<Multiproof> = Vec::new();
        if !inputs.genesis {
            locks.push(inputs.authorization_lock.clone());
        }
        for publication in &inputs.publications {
            let carried = locks
                .iter()
                .any(|lock| lock.encode() == publication.lock.encode());
            if !carried {
                locks.push(publication.lock.clone());
            }
        }
        if locks.len() > MAX_LOCKS_PER_ENTRY {
            return Err(EntryError::TooManyLocks(locks.len(), MAX_LOCKS_PER_ENTRY).into());
        }
        // stage the body, with the empty proofs map
        let mut staged = Entry::staged(version, vlad, prev, lipmaa, seqno, self.ops, locks);
        // run the prover transcript of each publication lock, in entry
        // order
        for publication in &inputs.publications {
            let name = publication.path.as_str().trim_start_matches('/');
            if name.is_empty() {
                return Err(EntryError::InvalidProofName.into());
            }
            let bytes = transcripts::prove(
                &publication.lock,
                committed,
                proposed,
                &staged,
                provider,
                Some(publication.path.as_str()),
                &publication.signer,
            )?;
            staged.insert_proof(String::from(name), bytes);
        }
        // run the entry-authorization prover transcript over the
        // complete /entry value
        let bytes = transcripts::prove(
            &inputs.authorization_lock,
            committed,
            proposed,
            &staged,
            provider,
            None,
            &inputs.authorization_signer,
        )?;
        staged.insert_proof(String::from(ENTRY_PROOF_NAME), bytes);
        // seal the complete entry with its address
        staged.seal()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BuildInputs, Builder, ENTRY_ADDRESS_LEN, ENTRY_PROOF_NAME, Entry, canonical_address,
        entry_link, null_link,
    };
    use crate::error::Error;
    use crate::pairs::Kvp;
    use crate::transcripts::ENTRY_AUTHORIZATION_LOCK;
    use crate::types::{SeqNo, Version};
    use core::fmt;
    use multi_codec::Codec;
    use multi_hash::Multihash;
    use multi_proof::{CryptoProvider, MpcithInputs, Verdict};
    use multi_trait::TryDecodeFrom;
    use multi_vlad::Vlad;

    /// the error of the null provider
    #[derive(Debug)]
    struct NullError;

    impl fmt::Display for NullError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "the null provider does no work")
        }
    }

    impl std::error::Error for NullError {}

    /// the check verdict of the null provider, always failed
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct NullVerdict;

    impl Verdict for NullVerdict {
        fn passed(&self) -> bool {
            false
        }
    }

    impl crate::provider::PassDetailled for NullVerdict {
        fn pass_detail(&self) -> Option<&crate::provider::PassDetail> {
            None
        }
    }

    /// the provider that does no work
    ///
    /// The provider of the build only signs, so the null provider returns
    /// one fixed byte string from `sign` and fails every check.
    #[derive(Default)]
    struct NullProvider;

    impl CryptoProvider for NullProvider {
        type Check = NullVerdict;
        type Error = NullError;

        fn hash(&self, data: &[u8], _codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
            Ok(data.to_vec())
        }

        fn sign(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok([0xaa, 0xbb].to_vec())
        }

        fn encapsulate(
            &self,
            _plaintext: &[u8],
            _public_key: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok(Vec::new())
        }

        fn check_decapsulate(
            &self,
            _sealed: &[u8],
            _expected: &[u8],
            _key_handle: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(NullVerdict)
        }

        fn check_combined_signature(
            &self,
            _signature: &[u8],
            _expected_msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(NullVerdict)
        }

        fn check_detached_signature(
            &self,
            _context: &[u8],
            _signature: &[u8],
            _msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(NullVerdict)
        }

        fn check_preimage(
            &self,
            _preimage: &[u8],
            _digest: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(NullVerdict)
        }

        fn check_mpcith(&self, _inputs: &MpcithInputs) -> Result<Self::Check, Self::Error> {
            Ok(NullVerdict)
        }

        fn prove_possession(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Err(NullError)
        }

        fn check_possession(
            &self,
            _context: &[u8],
            _proof: &[u8],
            _message: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Err(NullError)
        }
    }

    /// one build with no publications under the null provider
    fn test_entry(genesis: bool) -> Result<Entry, Error> {
        Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(&SeqNo::FIRST)
            .try_build(
                &Kvp::new(),
                &Kvp::new(),
                &NullProvider,
                &BuildInputs {
                    authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
                    authorization_signer: vec![7u8; 8],
                    publications: Vec::new(),
                    genesis,
                },
            )
    }

    /// the built entry carries the authorization lock, the entry proof,
    /// and the address of its complete canonical wire
    #[test]
    fn test_build_carries_the_locks_and_the_address() {
        let entry = test_entry(false).expect("the build carries the entry proof");
        assert_eq!(entry.locks().len(), 1);
        assert_eq!(entry.proof(ENTRY_PROOF_NAME), Some(&[0xaa, 0xbb][..]));
        assert_eq!(entry.ops().len(), 0);
        assert!(entry.proof("keys/primary").is_none());
        // the entry address covers every field, including the proofs
        let address = canonical_address(&entry.encode_canonical())
            .expect("the address of a built entry digests");
        assert_eq!(*entry.address(), address);
        // the genesis build carries no authorization lock
        let genesis = test_entry(true).expect("the genesis build carries no lock");
        assert_eq!(genesis.locks().len(), 0);
        assert!(genesis.is_genesis());
    }

    /// the composable encodings of one entry compose
    #[test]
    fn test_composable_encodings() {
        let entry = test_entry(false).expect("the build carries the entry proof");
        let canonical = entry.encode_canonical();
        let without = entry.encode_without_proof(Some(ENTRY_PROOF_NAME));
        let body = entry.encode_body();
        // the body is a prefix of both, and the proofs section of the
        // /entry value holds no entry proof
        assert_eq!(&canonical[..body.len()], &body[..]);
        assert_eq!(&without[..body.len()], &body[..]);
        // the entry proof contributes the count varuint, the name
        // varuint, the name, the data varuint, and the data
        assert_eq!(canonical.len(), body.len() + 10);
        assert_eq!(without.len(), body.len() + 1);
    }

    /// one entry round-trips through the wire
    #[test]
    fn test_wire_round_trip() {
        let entry = test_entry(false).expect("the build carries the entry proof");
        let wire = entry.encode_canonical();
        let (decoded, rest) = Entry::try_decode_from(&wire).expect("the wire decodes");
        assert_eq!(rest.len(), 0);
        assert_eq!(decoded, entry);
        assert_eq!(decoded.encode_canonical(), wire);
    }

    /// the proofs map encodes in ascending name order for any insert
    /// order
    #[test]
    fn test_sorted_proofs_encodings() {
        // one staged entry builds its proofs in one name order...
        let mut entry = Entry::staged(
            Version::CURRENT,
            Vlad::default(),
            null_link(),
            null_link(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        );
        entry.insert_proof(String::from(ENTRY_PROOF_NAME), Vec::new());
        entry.insert_proof(String::from("keys/recovery"), Vec::new());
        entry.insert_proof(String::from("keys/primary"), Vec::new());
        let one = entry.seal().expect("the sealed entry digests");
        // ...and its double builds them in the reverse name order
        let mut double = Entry::staged(
            Version::CURRENT,
            Vlad::default(),
            null_link(),
            null_link(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        );
        double.insert_proof(String::from(ENTRY_PROOF_NAME), Vec::new());
        double.insert_proof(String::from("keys/primary"), Vec::new());
        double.insert_proof(String::from("keys/recovery"), Vec::new());
        let double = double.seal().expect("the sealed entry digests");
        // both encode the same canonical bytes in ascending name order
        assert_eq!(one.encode_canonical(), double.encode_canonical());
        let names: Vec<&str> = one.proof_names().collect();
        assert_eq!(
            names,
            vec![ENTRY_PROOF_NAME, "keys/primary", "keys/recovery"]
        );
        assert_eq!(
            one.proofs().map(|(name, _)| name).collect::<Vec<&str>>(),
            names
        );
    }

    /// the address form carries the two prefix octets and the digest
    #[test]
    fn test_address_form() {
        let entry = test_entry(false).expect("the build carries the entry proof");
        assert_ne!(*entry.address(), Multihash::default());
        assert_eq!(Vec::from(entry.address()).len(), ENTRY_ADDRESS_LEN);
    }

    /// the entry link is the null form or the address form
    #[test]
    fn test_entry_link_gates() {
        let null = null_link();
        assert_eq!(
            entry_link(&Multihash::default()).expect("the null link takes"),
            null
        );
        // one blake3-256 multihash carries 34 bytes, neither the null
        // form nor the 66-byte address form
        let mut builder =
            multi_hash::Builder::new(Codec::Blake3).expect("blake3 is a hashing codec");
        builder.update([7u8; 32]);
        builder.output_len(32);
        let short = builder
            .try_build()
            .expect("the blake3-256 multihash builds");
        assert!(entry_link(&short).is_err());
    }
}
