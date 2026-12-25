// SPDX-License-Identifier: Apache-2.0

//! The entry of a provenance log
//!
//! An entry is one authenticated state change of the log. The fields sit
//! in the wire in one order: the version, the VLAD address, the previous
//! link, the lipmaa link, the sequence number, the operations, the lock
//! bindings, and the proofs.
//!
//! The VLAD address is the CID of the canonical bytes of the VLAD of the
//! log, in the form [`vlad_address`](crate::entry::vlad_address) computes: one CID version one whose
//! target codec is the VLAD codec and whose multihash is the 64-octet
//! address digest. Every entry of a log carries the same address, so an
//! entry names its log in 69 octets whatever the VLAD weighs. The genesis
//! entry carries the identity commit of the VLAD — the one-time signature
//! whose digest the VLAD names — at the `vlad` proof name, and the
//! verification rebuilds the VLAD from that commit and holds the address
//! to it.
//!
//! The lock bindings are the full binding set of the log after the entry,
//! in ascending path order, with one binding per path. The binding at the
//! root is the standing entry-authorization binding, and the other
//! bindings are the per-path verifier containers the governing lists
//! bind. The proofs are the proof data of the runs the acceptance gate
//! evaluates, keyed by one validated [`ProofName`].
//!
//! Three canonical encodings serve the runs of the log:
//!
//! - [`Entry::encode_canonical`] is the complete wire, including the
//!   proofs.
//! - [`Entry::encode_without_proof`] drops one named proof from the
//!   proofs map. The `/entry` value is this wire with the
//!   [`ENTRY_PROOF_NAME`](crate::entry::ENTRY_PROOF_NAME) name is dropped, so the entry proof commits to
//!   every other proof without committing to itself.
//! - [`Entry::encode_body`] stops before the proofs section. The
//!   `/ctx/entry/body` value is this wire.
//!
//! The entry address is one CID of the 64-octet multihash digest of
//! [`Entry::encode_canonical`]. The previous link and the lipmaa link
//! carry the same CID form, and the null link of a genesis entry is the
//! null CID.
//!
//! The build order of one entry runs at
//! `Builder::try_build`: the possession proof of each key-writing op,
//! then the op and binding runs of the governing bindings, then the
//! entry-authorization prover run over the entry that carries every
//! other proof.

use crate::error::{EntryError, Error, ProposalError};
use crate::limits::{MAX_LOCKS_PER_ENTRY, MAX_OPS_PER_ENTRY, MAX_PROOFS_PER_ENTRY};
use crate::lock::{LockBinding, ProofName};
use crate::op::Op;
use crate::pairs::Kvp;
use crate::proof::Multiproof;
use crate::proposal;
use crate::provider::PassDetailled;
use crate::types::{SeqNo, Version};
use core::cmp::Ordering;
use core::fmt;
use multi_base::Base;
use multi_cid::Cid;
use multi_codec::Codec;
use multi_hash::{Builder as MultihashBuilder, Multihash};
use multi_proof::{Context, CryptoProvider, Stack};
use multi_sig::Multisig;
use multi_trait::{EncodeInto, EncodeIntoBuffer, Null as _, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varbytes};
use multi_vlad::Vlad;
use std::collections::BTreeMap;

/// a base encoded provenance entry
pub type EncodedEntry = BaseEncoded<Entry>;

/// the multicodec sigil for a provenance entry
pub const SIGIL: Codec = Codec::ProvenanceLogEntry;

/// the digest length of the entry address, in octets
pub const ENTRY_ADDRESS_DIGEST_LEN: usize = 64;

/// the proof name of the entry-authorization proof
pub const ENTRY_PROOF_NAME: &str = "entry";

/// the proof name of the identity commit of the VLAD, which the genesis
/// entry alone carries
pub const VLAD_PROOF_NAME: &str = "vlad";

/// An Entry holds one authenticated state change of a provenance log
///
/// The operations apply to the name-value store. The lock bindings are
/// the full binding set of the log after the entry, one binding per name
/// path, in ascending path order. The proofs map holds the proof data of
/// the runs the acceptance gate evaluates, named after the run forms of
/// [`ProofName`].
///
/// The bindings and the proofs of an entry never name keys or handles of
/// the provider, so a complete entry is public data.
#[derive(Clone)]
pub struct Entry {
    /// the entry wire version
    pub(crate) version: Version,
    /// the address of the long lived address of this provenance log: the
    /// CID of the canonical VLAD bytes
    pub(crate) vlad: Cid,
    /// the CID of the previous entry address
    pub(crate) prev: Cid,
    /// lipmaa link provides O(log n) traversal between entries, in the
    /// CID form
    pub(crate) lipmaa: Cid,
    /// sequence numbering of entries
    pub(crate) seqno: SeqNo,
    /// operations on the name-value store in this entry
    pub(crate) ops: Vec<Op>,
    /// the full binding set of the log after the entry, in ascending
    /// path order
    pub(crate) locks: Vec<LockBinding>,
    /// the proof data of the runs, keyed by one validated proof name
    pub(crate) proofs: BTreeMap<ProofName, Vec<u8>>,
    /// the entry address of the complete canonical wire
    pub(crate) address: Cid,
}

impl PartialEq for Entry {
    /// Equality compares the content of the entry, not the wire records:
    /// the two links compare as the CIDs the fields carry, and the
    /// address, whose hash reads the canonical bytes of the entry, stays
    /// out of the comparison
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
            && self.vlad == other.vlad
            && self.prev == other.prev
            && self.lipmaa == other.lipmaa
            && self.seqno == other.seqno
            && self.ops == other.ops
            && self.locks == other.locks
            && self.proofs == other.proofs
    }
}

impl Eq for Entry {}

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
        let wire = self.encode_into();
        v.extend_from_slice(&wire);
    }
}

impl EncodeInto for Entry {
    fn encode_into(&self) -> Vec<u8> {
        crate::serde::multiformats::entry::encode(self)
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

    /// The decoder reads the canonical multiformats sigil frame, whose
    /// sigil varuint opens the frame and whose trailing bytes fall out
    /// of the parse.
    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        crate::serde::multiformats::entry::parse(bytes)
    }
}

/// the framed lock container that follows one binding path, with the
/// decoding rest
///
/// # Errors
///
/// Returns the decode error of the container, whose strict decode bounds
/// its own slice inside the frame.
pub(crate) fn container_of_frame(bytes: &[u8]) -> Result<(Multiproof, &[u8]), Error> {
    let (frame, rest) = Varbytes::try_decode_from(bytes)?;
    let inner = frame.to_inner();
    let (lock, _) = Multiproof::try_decode_from(inner.as_slice())?;
    Ok((lock, rest))
}

/// the varuint count of one capped wire section
///
/// The counts that enter the wire sit at or under the section caps in
/// both wire directions, so the fallback never carries a real section.
pub(crate) fn wire_count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// the section length under one cap, or the count that exceeded it
pub(crate) fn wire_len(count: u64, cap: usize) -> Result<usize, usize> {
    let len = usize::try_from(count).map_err(|_| usize::MAX)?;
    if len > cap {
        return Err(len);
    }
    Ok(len)
}

/// the hash codec of the address digests and of the VLAD commit digest
///
/// BLAKE3 at the 64-octet output under the default build, and SHA2-512
/// under the `fips` build. The entry address, the VLAD address, and the
/// commit digest the VLAD of a log carries all ride this codec, so a log
/// built under one build verifies under the same build alone.
#[cfg(feature = "fips")]
pub const ADDRESS_DIGEST_CODEC: Codec = Codec::Sha2512;

/// the hash codec of the address digests and of the VLAD commit digest
///
/// BLAKE3 at the 64-octet output under the default build, and SHA2-512
/// under the `fips` build. The entry address, the VLAD address, and the
/// commit digest the VLAD of a log carries all ride this codec, so a log
/// built under one build verifies under the same build alone.
#[cfg(not(feature = "fips"))]
pub const ADDRESS_DIGEST_CODEC: Codec = Codec::Blake3;

/// the 64-octet address digest of one canonical byte string
///
/// The digest is the 64-octet blake3 output under the default build and
/// the SHA2-512 digest under the `fips` build, so the address multihash
/// carries the two multihash prefix octets and a 64-octet digest, 66
/// bytes in total.
///
/// # Errors
///
/// Returns the multihash rejection of the builder.
pub(crate) fn address_digest(canonical: &[u8]) -> Result<Multihash, multi_hash::Error> {
    let mut builder = MultihashBuilder::new(ADDRESS_DIGEST_CODEC)?;
    builder.update(canonical);
    if ADDRESS_DIGEST_CODEC == Codec::Blake3 {
        builder.output_len(ENTRY_ADDRESS_DIGEST_LEN);
    }
    builder.try_build()
}

/// the entry address digest of canonical entry bytes
///
/// # Errors
///
/// Returns the multihash rejection of the builder.
pub(crate) fn entry_address(canonical: &[u8]) -> Result<Multihash, multi_hash::Error> {
    address_digest(canonical)
}

/// the VLAD address of one VLAD: the identity field every entry of the
/// log carries
///
/// The address is one CID version one whose target codec is the VLAD
/// codec and whose multihash is the 64-octet [address digest](ADDRESS_DIGEST_CODEC)
/// of the canonical multiformats bytes of the VLAD. The form is the
/// entry-address form over the VLAD codec, so the address weighs 70
/// octets whatever the VLAD weighs.
///
/// # Errors
///
/// Returns the multihash rejection of the digest, and the CID rejection
/// of the address form.
pub fn vlad_address(vlad: &Vlad) -> Result<Cid, Error> {
    let digest = address_digest(&vlad.encode_into())?;
    multi_cid::cid::Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::Vlad)
        .with_hash(&digest)
        .try_build()
        .map_err(Error::from)
}

/// the build profile of one VLAD address: its digest codec is the
/// address digest codec of this build
///
/// The identifiers of a log are build-scoped: the VLAD address, the
/// entry address, and the VLAD commit digest all ride
/// [`ADDRESS_DIGEST_CODEC`], so a log built over another profile carries
/// addresses this build cannot recompute. The verification names the
/// profile mismatch before any address compare, so a `fips` log under
/// the default build reads as a profile mismatch, not as a grafted
/// genesis or a foreign entry.
///
/// # Errors
///
/// Returns [`ProposalError::BuildProfileMismatch`] with the carried and
/// the expected codec.
pub(crate) fn check_build_profile(address: &Cid) -> Result<(), ProposalError> {
    let carried = address.hash.codec();
    if carried != ADDRESS_DIGEST_CODEC {
        return Err(ProposalError::BuildProfileMismatch {
            carried,
            expected: ADDRESS_DIGEST_CODEC,
        });
    }
    Ok(())
}

/// the VLAD address form, or a rejection
///
/// The identity field of an entry is one CID whose version codec is the
/// version one, whose target codec is the VLAD codec, and whose digest
/// carries [`ENTRY_ADDRESS_DIGEST_LEN`] octets. The null CID rejects: an
/// entry always names its log.
///
/// # Errors
///
/// Returns [`EntryError::MissingVlad`] for the null CID, and
/// [`EntryError::InvalidVladLinkVersion`],
/// [`EntryError::InvalidVladLinkTargetCodec`], or
/// [`EntryError::InvalidVladLinkDigest`] for the CID field the check
/// rejects.
pub(crate) fn check_vlad_link(cid: &Cid) -> Result<(), EntryError> {
    if cid.is_null() {
        return Err(EntryError::MissingVlad);
    }
    if cid.codec() != Codec::Cidv1 {
        return Err(EntryError::InvalidVladLinkVersion(cid.codec()));
    }
    if cid.target_codec != Codec::Vlad {
        return Err(EntryError::InvalidVladLinkTargetCodec(cid.target_codec));
    }
    if cid.hash.as_ref().len() != ENTRY_ADDRESS_DIGEST_LEN {
        return Err(EntryError::InvalidVladLinkDigest(cid.hash.as_ref().len()));
    }
    Ok(())
}

/// the entry CID of one entry-address multihash
///
/// The one canonical constructor of the entry address form: one CID
/// version one whose target codec is the provenance-log-entry codec and
/// whose hash is the given multihash.
///
/// # Errors
///
/// Returns the CID rejection of the builder.
pub fn entry_cid(multihash: &Multihash) -> Result<Cid, Error> {
    multi_cid::cid::Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::ProvenanceLogEntry)
        .with_hash(multihash)
        .try_build()
        .map_err(Error::from)
}

/// the content address of canonical entry bytes
///
/// The digest covers every field of the entry, including the proofs. The
/// verification of the log recomputes addresses of the links through this
/// rule.
///
/// # Errors
///
/// Returns the multihash rejection of the builder, and the CID rejection
/// of the address form.
pub fn canonical_address(canonical: &[u8]) -> Result<Cid, Error> {
    entry_cid(&entry_address(canonical)?)
}

/// the entry link form, or a rejection
///
/// A link is either the null CID, or one CID whose version codec is the
/// version one, whose target codec is the provenance-log-entry codec,
/// and whose digest carries [`ENTRY_ADDRESS_DIGEST_LEN`] octets. The
/// null CID of a genesis entry passes first, and every other CID rejects
/// with the error of the field it fails.
///
/// # Errors
///
/// Returns [`EntryError::InvalidLinkVersion`], [`EntryError::InvalidLinkTargetCodec`],
/// or [`EntryError::InvalidLinkDigest`] for the CID field the check rejects.
pub(crate) fn check_link(cid: &Cid) -> Result<(), EntryError> {
    if cid.is_null() {
        return Ok(());
    }
    if cid.codec() != Codec::Cidv1 {
        return Err(EntryError::InvalidLinkVersion(cid.codec()));
    }
    if cid.target_codec != Codec::ProvenanceLogEntry {
        return Err(EntryError::InvalidLinkTargetCodec(cid.target_codec));
    }
    if cid.hash.as_ref().len() != ENTRY_ADDRESS_DIGEST_LEN {
        return Err(EntryError::InvalidLinkDigest(cid.hash.as_ref().len()));
    }
    Ok(())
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
    /// The `/entry` value of the reserve names is this wire with the
    /// [`ENTRY_PROOF_NAME`] name dropped, so the entry proof commits to
    /// the other proofs without committing to itself.
    #[must_use]
    pub fn encode_without_proof(&self, exclude: Option<&ProofName>) -> Vec<u8> {
        crate::serde::multiformats::entry::encode_without_proof(self, exclude)
    }

    /// the body fields of the entry, as the active form carries them
    ///
    /// The `/ctx/entry/body` value is this wire. It carries the version,
    /// the VLAD, the links, the sequence number, the operations, and the
    /// lock bindings. The possession challenges derive from these bytes,
    /// so the challenges hash the bytes of the form.
    #[must_use]
    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::new();
        crate::serde::multiformats::entry::encode_body_into(self, &mut out);
        out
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

    /// the VLAD address of the log: the CID of the canonical VLAD bytes
    ///
    /// Every entry of a log carries the address [`vlad_address`]
    /// computes over the log's VLAD. The genesis entry carries the
    /// identity commit the address resolves through at the `vlad` proof
    /// name, so a verifier rebuilds the VLAD from the commit and holds
    /// the address to it.
    #[must_use]
    pub const fn vlad(&self) -> &Cid {
        &self.vlad
    }

    /// the identity commit of the VLAD, when the entry carries one
    ///
    /// The genesis entry alone carries the commit, at the `vlad` proof
    /// name: the combined one-time signature over the genesis lock
    /// whose digest the VLAD names.
    ///
    /// # Errors
    ///
    /// Reports [`EntryError::ProofNotMultisig`] when the value at the
    /// name decodes to no multisig.
    pub fn vlad_commit(&self) -> Result<Option<Multisig>, Error> {
        self.proof_multisig(&ProofName::vlad())
    }

    /// the CID of the previous link
    ///
    /// The null CID names the genesis link absence.
    #[must_use]
    pub const fn prev(&self) -> &Cid {
        &self.prev
    }

    /// the CID of the lipmaa link
    #[must_use]
    pub const fn lipmaa(&self) -> &Cid {
        &self.lipmaa
    }

    /// the operations of the entry, in entry order
    #[must_use]
    pub fn ops(&self) -> &[Op] {
        &self.ops
    }

    /// the lock bindings of the entry, in ascending path order
    ///
    /// The list is the full binding set of the log after the entry, so
    /// every list carries the binding at the root.
    #[must_use]
    pub fn locks(&self) -> &[LockBinding] {
        &self.locks
    }

    /// the proof data of one named proof
    #[must_use]
    pub fn proof(&self, name: &ProofName) -> Option<&[u8]> {
        self.proofs.get(name).map(Vec::as_slice)
    }

    /// the named proofs of the entry, in ascending name order
    pub fn proofs(&self) -> impl Iterator<Item = (&ProofName, &[u8])> {
        self.proofs
            .iter()
            .map(|(name, bytes)| (name, bytes.as_slice()))
    }

    /// the proof names of the entry, in ascending name order
    pub fn proof_names(&self) -> impl Iterator<Item = &ProofName> {
        self.proofs.keys()
    }

    /// the multisig of one named proof of the entry, when present
    ///
    /// The typed accessor of the proof ingest: the proof that a
    /// signature check consumes carries the `Multisig` form, so the
    /// caller that reads such a proof names it here. The absent name
    /// carries no proof, so the accessor reports none, and a name whose
    /// value decodes to no canonical multisig reports the framing
    /// rejection: the typed decode of [the decoders](crate::serde) and
    /// [the build](Builder::try_build) hold the same form, so an entry
    /// that decodes carries at least one canonical multisig at the
    /// name.
    ///
    /// # Errors
    ///
    /// Reports [`EntryError::ProofNotMultisig`] when the value of the
    /// name decodes to no multisig.
    pub fn proof_multisig(&self, name: &ProofName) -> Result<Option<Multisig>, Error> {
        let Some(bytes) = self.proof(name) else {
            return Ok(None);
        };
        crate::serde::decode_proof_multisig(bytes)
            .map(Some)
            .map_err(|_| {
                EntryError::ProofNotMultisig {
                    name: name.as_str().to_owned(),
                }
                .into()
            })
    }

    /// the entry address of the complete canonical wire
    #[must_use]
    pub const fn address(&self) -> &Cid {
        &self.address
    }

    /// whether the entry is the genesis entry of its log
    ///
    /// The genesis entry carries no previous link and the first sequence
    /// number, so the null comparison reads the null CID.
    #[must_use]
    pub fn is_genesis(&self) -> bool {
        self.seqno == SeqNo::FIRST && self.prev.is_null()
    }

    /// one staged entry for the runs of the build
    ///
    /// The staged entry carries the empty proofs map until the build adds
    /// them, and the build recomputes the address when the entry is
    /// complete.
    pub(crate) fn staged(
        version: Version,
        vlad: Cid,
        prev: Cid,
        lipmaa: Cid,
        seqno: SeqNo,
        ops: Vec<Op>,
        locks: Vec<LockBinding>,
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
            address: Cid::null(),
        }
    }

    /// add one named proof to a staged entry
    pub(crate) fn insert_proof(&mut self, name: ProofName, proof_bytes: Vec<u8>) {
        self.proofs.insert(name, proof_bytes);
    }

    /// take the fields of a staged entry and seal it with the address
    ///
    /// The address digests the complete canonical wire, including the
    /// proofs.
    pub(crate) fn seal(mut self) -> Result<Self, Error> {
        let canonical = self.encode_canonical();
        self.address = canonical_address(&canonical)?;
        Ok(self)
    }
}

/// the canonical build inputs of one entry
///
/// The build runs, in order: the possession proof of every key-writing
/// op, the runs of the governing bindings over the op and binding
/// targets, and the authorization run of the binding at `/` over the
/// entry, with the proof `entry`. The caller stages the operations first
/// and computes the proposed state with those operations applied, because
/// a run resolves the written keys against the proposed state.
#[derive(Clone)]
pub struct BuildInputs {
    /// the new binding set: the full binding set of the log after the
    /// entry, whose canonical form sorts by path and rejects one path
    /// twice
    pub bindings: Vec<LockBinding>,
    /// the governing binding set: the `locks` list of the previous
    /// entry, which every run of the entry reads
    ///
    /// A genesis entry passes an empty list: the entry governs itself,
    /// and its schedule runs over `bindings`, whose binding at `/` the
    /// `authorization_lock` plays also.
    pub governing: Vec<LockBinding>,
    /// the key handles of the key-writing ops, indexed by op position
    ///
    /// One handle per op position, with `None` for every op that writes
    /// no key. A missing handle on a key-writing op rejects the build.
    pub op_signers: Vec<Option<Vec<u8>>>,
    /// the key handles of the governing binding holders, indexed by the
    /// binding position of the governing list
    ///
    /// The run of governing binding `j` over one target signs with this
    /// handle. A run whose handle is missing rejects the build.
    pub change_signers: BTreeMap<usize, Vec<u8>>,
    /// the authorization lock of the entry
    ///
    /// The lock of the binding at `/` of the governing list, or the
    /// genesis lock of the VLAD on a genesis entry. The prover transcript
    /// of the lock produces the entry proof.
    pub authorization_lock: Multiproof,
    /// the key handle the authorization prover signs with
    ///
    /// The handle binds the relative name `signer` of the prover
    /// transcript.
    pub authorization_signer: Vec<u8>,
    /// the prebuilt combined recovery signature the entry proof carries
    ///
    /// When staged, the build skips its authorization prover run and
    /// inserts the bytes as the `/proofs/entry` value directly: the
    /// caller prebuilt the proof outside the build, over the entry
    /// authorization challenge the same build order computes, and the
    /// run the lock's prover transcript carries is the build's only
    /// other source of entry-proof bytes. The prebuilt proof rides the
    /// recovery flow, where the guardians sign the challenge with their
    /// shares and the builder combines the shares before it stages the
    /// entry.
    pub entry_proof: Option<Vec<u8>>,
    /// whether the authorization is the genesis lock of the VLAD
    pub genesis: bool,
}

impl fmt::Debug for BuildInputs {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("BuildInputs")
            .field("bindings", &self.bindings.len())
            .field("governing", &self.governing.len())
            .field("op_signers", &self.op_signers.len())
            .field("change_signers", &self.change_signers.len())
            .field("entry_proof", &self.entry_proof.is_some())
            .field("authorization_carried", &!self.genesis)
            .field("genesis", &self.genesis)
            .finish_non_exhaustive()
    }
}

/// Builder for Entry objects
///
/// The builder carries the body fields of the entry. The build order runs
/// in `Builder::try_build`: the possession proofs, the op and binding
/// proof runs, and the entry-authorization run over the entry that
/// carries every other proof.
#[derive(Debug, Default)]
pub struct Builder {
    version: Option<Version>,
    vlad: Option<Identity>,
    vlad_commit: Option<Vec<u8>>,
    prev: Option<Cid>,
    lipmaa: Option<Cid>,
    seqno: Option<SeqNo>,
    ops: Vec<Op>,
}

/// the staged identity of one build: the VLAD itself, or its address
#[derive(Debug)]
enum Identity {
    /// the VLAD, whose address the build computes
    Vlad(Vlad),
    /// the VLAD address, for a caller that holds the address alone
    Address(Cid),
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
    ///
    /// The build computes the [`vlad_address`] of the VLAD, the identity
    /// field the entry carries, and holds a staged
    /// [commit](Self::with_vlad_commit) to the VLAD before any run.
    #[must_use]
    pub fn with_vlad(mut self, vlad: &Vlad) -> Self {
        self.vlad = Some(Identity::Vlad(vlad.clone()));
        self
    }

    /// Set the VLAD address of the log
    ///
    /// The path of a caller that holds the address alone: an appended
    /// entry names its log through the address the log's entries carry,
    /// so the build needs no VLAD. The build holds the address to the
    /// [VLAD address form](vlad_address).
    #[must_use]
    pub fn with_vlad_address(mut self, address: &Cid) -> Self {
        self.vlad = Some(Identity::Address(address.clone()));
        self
    }

    /// Set the identity commit of the VLAD, for a genesis entry
    ///
    /// The genesis entry carries the combined one-time signature whose
    /// digest the VLAD names at the `vlad` proof name, so the verification
    /// rebuilds the VLAD from the commit. The build inserts the staged
    /// commit before any run, so the entry proof commits to it, and
    /// rejects a genesis build without one and a non-genesis build with
    /// one.
    #[must_use]
    pub fn with_vlad_commit(mut self, commit: &Multisig) -> Self {
        self.vlad_commit = Some(Vec::from(commit));
        self
    }

    /// Set the previous link
    #[must_use]
    pub fn with_prev(mut self, prev: &Cid) -> Self {
        self.prev = Some(prev.clone());
        self
    }

    /// Set the lipmaa link
    #[must_use]
    pub fn with_lipmaa(mut self, lipmaa: &Cid) -> Self {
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
    /// The build stages the body, computes the schedule the decision
    /// rule requires, and runs every run of the schedule in schedule
    /// order: the publication run of the binding at `/keys` proves the
    /// possession of every key the entry writes through the lock's own
    /// program, and the other runs sign with the handle the caller
    /// stages for the binding or for the op. The build rejects a
    /// schedule whose required proof count exceeds
    /// [`MAX_PROOFS_PER_ENTRY`]
    /// before the first run, and runs the authorization prover last over
    /// the entry that carries every other proof, so the entry proof
    /// commits to every other proof. The build then seals the complete
    /// entry with its address.
    ///
    /// A staged [`BuildInputs::entry_proof`] replaces the authorization
    /// prover run: the build inserts the staged bytes as the entry proof
    /// directly, and the caller carries the responsibility for the proof
    /// the bytes carry.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::MissingVlad`] when no VLAD is staged, the
    /// VLAD address form errors for a staged address outside the form,
    /// [`EntryError::MissingVladCommit`] for a genesis build without a
    /// staged commit, [`EntryError::UnexpectedVladCommit`] for a
    /// non-genesis build with one, the multi-vlad rejection of a staged
    /// commit the staged VLAD does not name, the
    /// entry cap errors when a staged section exceeds its cap, the
    /// canonical binding list errors, the keys-rule rejections of the
    /// staged operations, and the evaluation errors of the prover runs
    /// through [`Error::Eval`].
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
        // the identity field: the address of the staged VLAD, or the
        // staged address held to the address form
        let vlad = match self.vlad.ok_or(EntryError::MissingVlad)? {
            Identity::Vlad(vlad) => {
                // a staged commit binds to the staged VLAD before any run
                if let Some(commit) = self.vlad_commit.as_deref() {
                    let commit = crate::serde::decode_proof_multisig(commit).map_err(|_| {
                        EntryError::ProofNotMultisig {
                            name: VLAD_PROOF_NAME.to_owned(),
                        }
                    })?;
                    vlad.check_commit(&commit)?;
                }
                vlad_address(&vlad)?
            }
            Identity::Address(address) => {
                // the address path is the non-genesis path: the genesis
                // build binds its commit to the VLAD itself
                if inputs.genesis {
                    return Err(EntryError::GenesisNeedsVlad.into());
                }
                check_vlad_link(&address)?;
                address
            }
        };
        // the identity commit rides the genesis entry alone
        if inputs.genesis && self.vlad_commit.is_none() {
            return Err(EntryError::MissingVladCommit.into());
        }
        if !inputs.genesis && self.vlad_commit.is_some() {
            return Err(EntryError::UnexpectedVladCommit.into());
        }
        let seqno = self.seqno.unwrap_or(SeqNo::FIRST);
        let prev = self.prev.unwrap_or_else(Cid::null);
        let lipmaa = self.lipmaa.unwrap_or_else(Cid::null);
        if self.ops.len() > MAX_OPS_PER_ENTRY {
            return Err(EntryError::TooManyOps(self.ops.len(), MAX_OPS_PER_ENTRY).into());
        }
        if inputs.bindings.len() > MAX_LOCKS_PER_ENTRY {
            return Err(
                EntryError::TooManyLocks(inputs.bindings.len(), MAX_LOCKS_PER_ENTRY).into(),
            );
        }
        // the canonical binding list: one binding per path, ascending
        let bindings = LockBinding::canonical(inputs.bindings.clone())?;
        // the keys rule holds over the staged operations, against the
        // binding list the schedule runs over: a genesis entry governs
        // itself
        let ops = self.ops;
        let governing = if inputs.genesis {
            &bindings
        } else {
            &inputs.governing
        };
        proposal::check_keys_rule(&ops, governing)?;
        // the schedule the build runs, and the proof cap over its runs:
        // one proof per required run, plus the entry authorization, plus
        // the identity commit of a genesis entry
        let runs = proposal::required_runs(&ops, governing, &bindings);
        let required = runs.len().checked_add(1 + usize::from(inputs.genesis));
        match required {
            Some(count) if count > MAX_PROOFS_PER_ENTRY => {
                return Err(EntryError::TooManyProofs(count, MAX_PROOFS_PER_ENTRY).into());
            }
            None => {
                return Err(EntryError::TooManyProofs(usize::MAX, MAX_PROOFS_PER_ENTRY).into());
            }
            Some(_) => {}
        }
        // stage the body, with the empty proofs map
        let mut staged = Entry::staged(
            version,
            vlad,
            prev,
            lipmaa,
            seqno,
            ops.clone(),
            bindings.clone(),
        );
        // the identity commit of a genesis entry rides at the vlad name
        // before any run, so every proof of the entry commits to it
        if let Some(commit) = self.vlad_commit {
            if crate::serde::decode_proof_multisig(&commit).is_err() {
                return Err(EntryError::ProofNotMultisig {
                    name: VLAD_PROOF_NAME.to_owned(),
                }
                .into());
            }
            staged.insert_proof(ProofName::vlad(), commit);
        }
        // every run starts from the empty stack the run owns: the
        // interpreter replaces the caller stack with an empty one
        let mut stack = Stack::new();
        // run every run the schedule requires, in schedule order: the
        // publication run of the binding at /keys proves the possession
        // of the key the op publishes, and the other runs sign with the
        // handle the caller staged for the binding or for the op
        for run in runs {
            let signer = match run.op {
                Some(index)
                    if proposal::key_publication(&ops[index]).is_some()
                        && governing[run.binding].lock()
                            == &*crate::transcripts::KEY_PUBLICATION_LOCK =>
                {
                    inputs
                        .op_signers
                        .get(index)
                        .and_then(Option::as_ref)
                        .cloned()
                }
                _ => inputs.change_signers.get(&run.binding).cloned(),
            };
            let seat = run.seat(governing, staged.locks());
            let op = run.op.and_then(|index| ops.get(index));
            let context = crate::context::BindingContext::new(
                &mut stack,
                committed,
                proposed,
                &staged,
                governing[run.binding].lock(),
                run.name.clone(),
                op,
                seat,
                provider,
                multi_transcript::TranscriptRole::Prover,
                signer,
            )?;
            let proof_bytes = proof_of(context)?;
            staged.insert_proof(run.name, proof_bytes);
        }
        // run the authorization prover last, over the entry that carries
        // every other proof: the prebuilt entry proof skips the run, and
        // the bytes the caller staged carry the combined recovery
        // signature the build inserts
        let proof_bytes = if let Some(combined) = inputs.entry_proof.clone() {
            combined
        } else {
            let signer = Some(inputs.authorization_signer.clone());
            let outcome = if inputs.genesis {
                crate::context::GenesisContext::new(
                    &mut stack,
                    committed,
                    proposed,
                    &staged,
                    &inputs.authorization_lock,
                    provider,
                    multi_transcript::TranscriptRole::Prover,
                    signer,
                )?
                .evaluate()
            } else {
                crate::context::EntryContext::new(
                    &mut stack,
                    committed,
                    proposed,
                    &staged,
                    &inputs.authorization_lock,
                    provider,
                    multi_transcript::TranscriptRole::Prover,
                    signer,
                )?
                .evaluate()
            };
            proof_bytes_of(outcome)?
        };
        // the typed ingest of the build: the proof that a signature
        // check consumes is a multisig. The genesis build runs the
        // entry proof through the genesis lock's signature check, so
        // its value at the entry name decodes as a multisig. Every
        // other build keeps the proof form its provider carries: the
        // genesis form types the entry proof at the decode of the wire
        // and the readable, whose check the build meets with the frame
        // the signature provider signs, and a custom CheckPreimage
        // root keeps the raw preimage proof and a CheckDecapsulate
        // root keeps the sealed proof.
        if inputs.genesis && crate::serde::decode_proof_multisig(&proof_bytes).is_err() {
            return Err(EntryError::ProofNotMultisig {
                name: ENTRY_PROOF_NAME.to_owned(),
            }
            .into());
        }
        staged.insert_proof(ProofName::entry(), proof_bytes);
        // seal the complete entry with its address
        staged.seal()
    }
}

/// the proof byte string of one prover run outcome
fn proof_bytes_of(
    outcome: Result<crate::context::EvalOutcome, crate::context::EvalError>,
) -> Result<Vec<u8>, Error> {
    match outcome? {
        crate::context::EvalOutcome::Proof(bytes) => Ok(bytes),
        crate::context::EvalOutcome::Verified(_) => {
            Err(crate::context::EvalError::ProofData.into())
        }
    }
}

/// run one context of the engine to its proof byte string
fn proof_of<X>(mut context: X) -> Result<Vec<u8>, crate::context::EvalError>
where
    X: Context<crate::engine::PlogEngine, Name = String, Value = Vec<u8>>,
{
    match context.evaluate()? {
        crate::context::EvalOutcome::Proof(bytes) => Ok(bytes),
        crate::context::EvalOutcome::Verified(_) => Err(crate::context::EvalError::ProofData),
    }
}

#[cfg(test)]
mod tests {
    use super::wire_count;
    use super::{
        BuildInputs, Builder, ENTRY_ADDRESS_DIGEST_LEN, ENTRY_PROOF_NAME, Entry, canonical_address,
        check_link, check_vlad_link,
    };
    use crate::error::ProposalError;
    use multi_key::Multikey;

    /// the fixed multisig proof the null provider signs
    ///
    /// The typed ingest of the build and the decode hold the entry
    /// proof of the genesis form to the `Multisig` form, so the fixed
    /// sign output of the provider rides one canonical multisig frame,
    /// whose fixed message and signature bytes keep the entries of the
    /// tests byte-deterministic.
    #[must_use]
    fn null_multisig() -> multi_sig::Multisig {
        multi_sig::Builder::new(Codec::EddsaMsig)
            .with_message_bytes(b"null provider")
            .with_signature_bytes(&[0xaa, 0xbb])
            .try_build()
            .expect("the fixed multisig frame builds")
    }

    /// the canonical bytes of [`null_multisig`]
    #[must_use]
    fn null_multisig_frame() -> Vec<u8> {
        Vec::from(&null_multisig())
    }

    /// the VLAD address the tests stage: the address of the null VLAD
    ///
    /// The address form holds in every build, and the tests that build
    /// over the null provider bind no commit to it.
    #[must_use]
    fn test_vlad_address() -> Cid {
        super::vlad_address(&Vlad::default()).expect("the null VLAD digests")
    }

    /// one minted identity of the build's suite: a fresh depth-one
    /// merkle-Lamport key signs a test container through the log's VLAD
    /// builder, so the VLAD and its commit bind under every profile
    #[must_use]
    fn test_identity() -> multi_vlad::Minted {
        #[cfg(feature = "fips")]
        let codec = Codec::LamportMerkleSha2512Priv;
        #[cfg(not(feature = "fips"))]
        let codec = Codec::LamportMerkleBlake3512Priv;
        let key =
            multi_key::Builder::new_from_random_bytes_with_depth(codec, 1, &mut rand_010::rng())
                .expect("the identity key stages")
                .try_build()
                .expect("the identity key mints");
        crate::wire::vlad_builder()
            .with_signing_key(&key)
            .with_message(&multi_vlad::container(b"test identity"))
            .try_build_advance()
            .expect("the identity mints")
            .0
    }
    use crate::error::{EntryError, Error};
    use crate::key::Key;
    use crate::lock::{LockBinding, ProofName};
    use crate::pairs::Kvp;
    use crate::proof::{Family, Multiproof, Purpose};
    use crate::transcripts::ENTRY_AUTHORIZATION_LOCK;
    use crate::types::{SeqNo, Version};
    use core::fmt;
    use multi_cid::Cid;
    use multi_codec::Codec;
    use multi_hash::Builder as MultihashBuilder;
    use multi_proof::{CryptoProvider, MpcithInputs, PublicValue, Verdict};
    use multi_trait::Null as _;
    use multi_trait::TryDecodeFrom;
    use multi_trait::{EncodeInto, EncodeIntoBuffer};
    use multi_util::CodecInfo as _;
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
            Ok(null_multisig_frame())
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

    /// the container of one plain test lock, for the binding tests
    fn test_lock() -> Multiproof {
        multi_proof::Builder::<Purpose, Family, crate::engine::PlogEngine>::engine(
            Purpose::EventAuthorization,
            Family::Signature,
        )
        .public_values(vec![
            PublicValue::Bytes(b"one".to_vec()),
            PublicValue::Bytes(b"two".to_vec()),
        ])
        .verifier(vec![
            crate::engine::LockInstruction::Push(multi_transcript::ValueIndex::new(0)),
            crate::engine::LockInstruction::Push(multi_transcript::ValueIndex::new(1)),
            crate::engine::LockInstruction::CheckEqVerify,
        ])
        .try_build()
        .expect("the test lock compiles")
    }

    /// one entry built under the null provider, with no ops and the
    /// bindings the test stages
    fn test_entry(bindings: Vec<LockBinding>) -> Result<Entry, Error> {
        Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(&SeqNo::FIRST)
            .try_build(
                &Kvp::new(),
                &Kvp::new(),
                &NullProvider,
                &BuildInputs {
                    bindings,
                    governing: Vec::new(),
                    op_signers: Vec::new(),
                    change_signers: std::collections::BTreeMap::new(),
                    authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
                    authorization_signer: vec![7u8; 8],
                    entry_proof: None,
                    genesis: false,
                },
            )
    }

    /// the ops-carrying wire of one entry the test hand-builds, with
    /// the op, binding, and proof sections the test names
    fn hand_ops_wire(
        version: u64,
        ops: &[crate::Op],
        bindings: &[(&str, Multiproof)],
        proofs: &[(&str, &[u8])],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        // the sigil and the version
        u64::from(Codec::ProvenanceLogEntry).encode_into_buffer(&mut out);
        version.encode_into_buffer(&mut out);
        // the vlad address and the null links
        out.extend(test_vlad_address().encode_into());
        let null: Vec<u8> = Cid::null().encode_into();
        out.extend_from_slice(&null);
        out.extend_from_slice(&null);
        // the seqno and the ops, in the order the test carries
        SeqNo::FIRST.as_u64().encode_into_buffer(&mut out);
        wire_count(ops.len()).encode_into_buffer(&mut out);
        for op in ops {
            op.encode_into_buffer(&mut out);
        }
        // the bindings, in the order the test carries
        wire_count(bindings.len()).encode_into_buffer(&mut out);
        for (path, lock) in bindings {
            let path = Key::try_from(*path).expect("the test path builds");
            path.encode_into_buffer(&mut out);
            let container = lock.encode();
            wire_count(container.len()).encode_into_buffer(&mut out);
            out.extend_from_slice(&container);
        }
        // the proofs, in the order the test carries
        wire_count(proofs.len()).encode_into_buffer(&mut out);
        for (name, proof_bytes) in proofs {
            wire_count(name.len()).encode_into_buffer(&mut out);
            out.extend_from_slice(name.as_bytes());
            wire_count(proof_bytes.len()).encode_into_buffer(&mut out);
            out.extend_from_slice(proof_bytes);
        }
        out
    }

    /// the wire of one entry the test hand-builds, with the binding
    /// and proof sections the test names
    fn hand_wire(
        version: u64,
        bindings: &[(&str, Multiproof)],
        proofs: &[(&str, &[u8])],
    ) -> Vec<u8> {
        hand_ops_wire(version, &[], bindings, proofs)
    }

    /// a built entry carries the entry proof and the address of its
    /// complete canonical wire
    #[test]
    fn test_build_carries_the_locks_and_the_address() {
        let entry = test_entry(Vec::new()).expect("the build carries the entry proof");
        assert_eq!(entry.locks().len(), 0);
        assert_eq!(
            entry.proof(&ProofName::entry()),
            Some(&null_multisig_frame()[..])
        );
        assert_eq!(entry.ops().len(), 0);
        assert!(entry.proof(&ProofName::op_lock(0, 0)).is_none());
        // the entry address covers every field, including the proofs
        let address = canonical_address(&entry.encode_canonical())
            .expect("the address of a built entry digests");
        assert_eq!(*entry.address(), address);
    }

    /// a built entry carries the binding list in ascending path order,
    /// and the wire form frames the path and the container
    #[test]
    fn test_build_carries_the_binding_list() {
        let binding = LockBinding::new(
            Key::try_from("/keys/").expect("the path builds"),
            test_lock(),
        )
        .expect("the binding builds");
        let entry = test_entry(vec![
            LockBinding::new(Key::default(), (*ENTRY_AUTHORIZATION_LOCK).clone())
                .expect("the root binding builds"),
            binding,
        ])
        .expect("the build stages the binding list");
        assert_eq!(entry.locks().len(), 2);
        assert_eq!(entry.locks()[0].path(), &Key::default());
        assert_eq!(
            entry.locks()[1].path(),
            &Key::try_from("/keys/").expect("the keys folder builds")
        );
        // the canonical wire decodes back to the same entry
        let wire = entry.encode_canonical();
        let (decoded, rest) = Entry::try_decode_from(&wire).expect("the wire decodes");
        assert_eq!(rest.len(), 0);
        assert_eq!(decoded, entry);
    }

    /// the composable encodings of one entry compose
    /// the body is a prefix of the canonical wire, and the proofs
    /// section of the /entry value holds no entry proof
    #[test]
    fn test_composable_encodings() {
        let entry = test_entry(Vec::new()).expect("the build carries the entry proof");
        let canonical = entry.encode_canonical();
        let without = entry.encode_without_proof(Some(&ProofName::entry()));
        let body = entry.encode_body();
        // the body is a prefix of both, and the proofs section of the
        // /entry value holds no entry proof
        assert_eq!(&canonical[..body.len()], &body[..]);
        assert_eq!(&without[..body.len()], &body[..]);
        // the entry proof contributes the count varuint, the name
        // varuint, the name, the data varuint, and the data
        let frame = null_multisig_frame();
        let mut sink = Vec::new();
        wire_count(frame.len()).encode_into_buffer(&mut sink);
        assert_eq!(
            canonical.len(),
            body.len() + 1 + 1 + ENTRY_PROOF_NAME.len() + sink.len() + frame.len()
        );
        assert_eq!(without.len(), body.len() + 1);
    }

    /// one entry round-trips through the wire
    #[test]
    fn test_wire_round_trip() {
        let entry = test_entry(Vec::new()).expect("the build carries the entry proof");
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
        // one staged entry builds its proofs in one insert order...
        let mut entry = Entry::staged(
            Version::CURRENT,
            test_vlad_address(),
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        );
        entry.insert_proof(ProofName::entry(), Vec::new());
        entry.insert_proof(ProofName::bind_lock(0, 0), Vec::new());
        entry.insert_proof(ProofName::op_lock(0, 1), Vec::new());
        let one = entry.seal().expect("the sealed entry digests");
        // ...and its double builds them in the reverse order
        let mut double = Entry::staged(
            Version::CURRENT,
            test_vlad_address(),
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        );
        double.insert_proof(ProofName::op_lock(0, 1), Vec::new());
        double.insert_proof(ProofName::bind_lock(0, 0), Vec::new());
        double.insert_proof(ProofName::entry(), Vec::new());
        let double = double.seal().expect("the sealed entry digests");
        // both encode the same canonical bytes in ascending name order
        assert_eq!(one.encode_canonical(), double.encode_canonical());
        let names: Vec<String> = one
            .proof_names()
            .map(|name| String::from(name.as_str()))
            .collect();
        assert_eq!(
            names,
            vec![
                ProofName::bind_lock(0, 0).to_string(),
                ProofName::entry().to_string(),
                ProofName::op_lock(0, 1).to_string(),
            ]
        );
        assert_eq!(
            one.proofs()
                .map(|(name, _)| String::from(name.as_str()))
                .collect::<Vec<String>>(),
            names
        );
    }

    /// the wire of the current version model rejects an earlier version
    /// the version 4 wire rejects
    #[test]
    fn test_version_4_wire_rejects() {
        let wire = hand_wire(4, &[], &[]);
        let why = Entry::try_from(&wire[..]).expect_err("the version 4 wire rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::InvalidVersion(4))),
            "the version 4 wire rejects: {why:?}"
        );
    }

    /// the binding list of the wire rejects a descent and a duplicate
    /// path
    /// the binding list of the wire rejects a descent and a duplicate
    /// path
    #[test]
    fn test_unsorted_and_duplicate_bindings_reject() {
        let lock = test_lock();
        // one descent, which the ascending order rejects
        let wire = hand_wire(
            Version::CURRENT.as_u64(),
            &[("/keys/b", lock.clone()), ("/keys/a", lock.clone())],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the descending list rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::UnsortedBindings)),
            "the descending list rejects: {why:?}"
        );
        // one repeated path, which the same order check rejects
        let wire = hand_wire(
            Version::CURRENT.as_u64(),
            &[("/keys/a", lock.clone()), ("/keys/a", lock.clone())],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the repeated path rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::UnsortedBindings)),
            "the repeated path rejects: {why:?}"
        );
    }

    /// the binding list of the wire rejects a binding on a reserved path
    #[test]
    fn test_reserved_binding_path_rejects() {
        let lock = test_lock();
        for path in ["/version/one", "/ctx/one", "/ops/0"] {
            let wire = hand_wire(Version::CURRENT.as_u64(), &[(path, lock.clone())], &[]);
            let why = Entry::try_from(&wire[..]).expect_err("the reserved path rejects");
            let Error::Entry(EntryError::ReservedBindingPath { path: reserved }) = why else {
                panic!("the reserved path rejects with its own error: {why:?}");
            };
            assert_eq!(reserved, *path);
        }
    }

    /// the proof names of the wire reject a name outside the proof-name
    /// forms, and an index outside the entry
    #[test]
    fn test_proof_name_forms_and_ranges_reject() {
        let lock = test_lock();
        // a leading zero names no form
        let wire = hand_wire(
            Version::CURRENT.as_u64(),
            &[("/keys/", lock.clone())],
            &[("bind/01/lock/0", b"")],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the leading zero rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::InvalidProofName)),
            "the leading zero rejects: {why:?}"
        );
        // an unknown form rejects
        let wire = hand_wire(
            Version::CURRENT.as_u64(),
            &[("/keys/", lock.clone())],
            &[("keys/primary", b"")],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the unknown form rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::InvalidProofName)),
            "the unknown form rejects: {why:?}"
        );
        // the retired possession form names no form
        let wire = hand_wire(
            Version::CURRENT.as_u64(),
            &[("/keys/", lock.clone())],
            &[("op/7/possession", b"")],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the retired form rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::InvalidProofName)),
            "the retired form rejects: {why:?}"
        );
        // a lock run of an op outside the entry rejects
        let wire = hand_wire(
            Version::CURRENT.as_u64(),
            &[("/keys/", lock.clone())],
            &[("op/7/lock/0", b"")],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the op index rejects");
        let Error::Entry(EntryError::ProofIndexOutOfRange { name }) = why else {
            panic!("the op index rejects with its own error: {why:?}");
        };
        assert_eq!(name, "op/7/lock/0");
        // a bind index outside the bindings rejects
        let wire = hand_wire(
            Version::CURRENT.as_u64(),
            &[("/keys/", lock.clone())],
            &[("bind/1/lock/0", b"")],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the bind index rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::ProofIndexOutOfRange { .. })),
            "the bind index rejects: {why:?}"
        );
    }

    /// the proofs map of the wire rejects a descent and a repeat in the
    /// name order
    #[test]
    fn test_unordered_proofs_reject() {
        let lock = test_lock();
        // one descent: entry names sort before the bind names
        let wire = hand_wire(
            Version::CURRENT.as_u64(),
            &[("/keys/", lock.clone())],
            &[
                (ProofName::entry().as_str(), b""),
                (ProofName::bind_lock(0, 0).as_str(), b""),
            ],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the descending names reject");
        assert!(
            matches!(why, Error::Entry(EntryError::UnorderedProofs)),
            "the descending names reject: {why:?}"
        );
        // one repeated name rejects on the same order rule
        let wire = hand_wire(
            Version::CURRENT.as_u64(),
            &[("/keys/", lock.clone())],
            &[
                (ProofName::entry().as_str(), b""),
                (ProofName::entry().as_str(), b""),
            ],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the repeated name rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::UnorderedProofs)),
            "the repeated name rejects: {why:?}"
        );
    }

    /// the VLAD address form: one CID version one over the vlad codec
    /// with the 64-octet digest, and every other CID rejects on the field
    /// it fails
    #[test]
    fn test_vlad_address_form() {
        let address = test_vlad_address();
        assert_eq!(address.codec(), Codec::Cidv1);
        assert_eq!(address.target_codec, Codec::Vlad);
        assert_eq!(address.hash.as_ref().len(), ENTRY_ADDRESS_DIGEST_LEN);
        assert!(check_vlad_link(&address).is_ok());
        // the address digests the canonical VLAD bytes under the address
        // digest codec
        let digest =
            super::address_digest(&Vlad::default().encode_into()).expect("the null VLAD digests");
        assert_eq!(address.hash, digest);
        // the null CID names no log
        assert!(matches!(
            check_vlad_link(&Cid::null()),
            Err(EntryError::MissingVlad)
        ));
        // an entry address is not a VLAD address: the target codec rejects
        let entry = test_entry(Vec::new()).expect("the build carries the entry proof");
        assert!(matches!(
            check_vlad_link(entry.address()),
            Err(EntryError::InvalidVladLinkTargetCodec(
                Codec::ProvenanceLogEntry
            ))
        ));
        // a short digest rejects: the 32-octet sha2-256 multihash decodes
        // from its wire in every build, where the pqc multi-hash builder
        // serves no 256-bit form
        let mut short_wire = vec![0x12u8, 0x20];
        short_wire.extend_from_slice(&[0x55; 32]);
        let (short_digest, _) = multi_hash::Multihash::try_decode_from(&short_wire)
            .expect("the short multihash decodes");
        let short = multi_cid::cid::Builder::new(Codec::Cidv1)
            .with_target_codec(Codec::Vlad)
            .with_hash(&short_digest)
            .try_build()
            .expect("the short CID builds");
        assert!(matches!(
            check_vlad_link(&short),
            Err(EntryError::InvalidVladLinkDigest(32))
        ));
        // the wire rejects an entry whose identity field is the null CID
        let mut out = Vec::new();
        u64::from(Codec::ProvenanceLogEntry).encode_into_buffer(&mut out);
        Version::CURRENT.as_u64().encode_into_buffer(&mut out);
        out.extend(Cid::null().encode_into());
        out.extend(Cid::null().encode_into());
        out.extend(Cid::null().encode_into());
        SeqNo::FIRST.as_u64().encode_into_buffer(&mut out);
        for _ in 0..3 {
            wire_count(0).encode_into_buffer(&mut out);
        }
        let why = Entry::try_from(&out[..]).expect_err("the null identity rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::MissingVlad)),
            "the null identity rejects: {why:?}"
        );
    }

    /// the identity commit rides the genesis build alone: a genesis
    /// build without one rejects, a non-genesis build with one rejects,
    /// and a staged VLAD holds a staged commit to itself
    #[test]
    fn test_build_gates_the_identity_commit() {
        let inputs = |genesis: bool| BuildInputs {
            bindings: Vec::new(),
            governing: Vec::new(),
            op_signers: Vec::new(),
            change_signers: std::collections::BTreeMap::new(),
            authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
            authorization_signer: vec![7u8; 8],
            entry_proof: Some(null_multisig_frame()),
            genesis,
        };
        let identity = test_identity();
        // a genesis build without the commit rejects
        let why = Builder::default()
            .with_vlad(&identity.vlad)
            .try_build(&Kvp::new(), &Kvp::new(), &NullProvider, &inputs(true))
            .expect_err("the commit-less genesis build rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::MissingVladCommit)),
            "the commit-less genesis build rejects: {why:?}"
        );
        // a genesis build over the address path rejects: the genesis
        // build binds its commit to the VLAD itself
        let why = Builder::default()
            .with_vlad_address(&test_vlad_address())
            .with_vlad_commit(&identity.commit)
            .try_build(&Kvp::new(), &Kvp::new(), &NullProvider, &inputs(true))
            .expect_err("the address path rejects the genesis build");
        assert!(
            matches!(why, Error::Entry(EntryError::GenesisNeedsVlad)),
            "the address path rejects the genesis build: {why:?}"
        );
        // a non-genesis build with the commit rejects
        let why = Builder::default()
            .with_vlad_address(&test_vlad_address())
            .with_vlad_commit(&null_multisig())
            .try_build(&Kvp::new(), &Kvp::new(), &NullProvider, &inputs(false))
            .expect_err("the non-genesis commit rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::UnexpectedVladCommit)),
            "the non-genesis commit rejects: {why:?}"
        );
        // a staged VLAD binds the staged commit: the null VLAD names no
        // commit, so the multi-vlad rule rejects before any run
        let why = Builder::default()
            .with_vlad(&Vlad::default())
            .with_vlad_commit(&null_multisig())
            .try_build(&Kvp::new(), &Kvp::new(), &NullProvider, &inputs(true))
            .expect_err("the unbound commit rejects");
        assert!(
            matches!(why, Error::Multivlad(_)),
            "the unbound commit rejects through multi-vlad: {why:?}"
        );
        // the genesis build carries the commit at the vlad name, and the
        // wire and the readable form both round-trip it
        let built = Builder::default()
            .with_vlad(&identity.vlad)
            .with_vlad_commit(&identity.commit)
            .try_build(&Kvp::new(), &Kvp::new(), &NullProvider, &inputs(true))
            .expect("the genesis build carries the commit");
        assert_eq!(
            built.vlad(),
            &super::vlad_address(&identity.vlad).expect("the VLAD digests")
        );
        assert_eq!(
            built.proof(&ProofName::vlad()),
            Some(&Vec::from(&identity.commit)[..])
        );
        assert_eq!(
            built.vlad_commit().expect("the commit decodes"),
            Some(identity.commit.clone())
        );
        let decoded = Entry::try_from(&built.encode_canonical()[..]).expect("the wire decodes");
        assert_eq!(decoded, built);
        let text = serde_json::to_string(&built).expect("the entry serializes");
        let decoded: Entry = serde_json::from_str(&text).expect("the readable form decodes");
        assert_eq!(decoded, built);
    }

    /// a non-genesis entry that carries the vlad name rejects at the
    /// decode of the wire and of the readable form
    #[test]
    fn test_a_non_genesis_vlad_proof_rejects_at_decode() {
        let genesis = test_entry(Vec::new()).expect("the build carries the entry proof");
        let mut later = Entry::staged(
            Version::CURRENT,
            test_vlad_address(),
            genesis.address().clone(),
            genesis.address().clone(),
            SeqNo::new(1),
            Vec::new(),
            Vec::new(),
        );
        later.insert_proof(ProofName::entry(), null_multisig_frame());
        later.insert_proof(ProofName::vlad(), null_multisig_frame());
        let later = later.seal().expect("the later entry seals");
        let why = Entry::try_from(&later.encode_canonical()[..])
            .expect_err("the non-genesis vlad proof rejects at the wire");
        assert!(
            matches!(why, Error::Entry(EntryError::UnexpectedVladCommit)),
            "the non-genesis vlad proof rejects at the wire: {why:?}"
        );
        let text = serde_json::to_string(&later).expect("the entry serializes");
        let why = serde_json::from_str::<Entry>(&text)
            .expect_err("the non-genesis vlad proof rejects at the readable form");
        assert!(
            why.to_string().contains("identity commit"),
            "the non-genesis vlad proof rejects at the readable form: {why}"
        );
        // the genesis form holds the vlad name to the multisig form
        let mut garbled = Entry::staged(
            Version::CURRENT,
            test_vlad_address(),
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        );
        garbled.insert_proof(ProofName::entry(), null_multisig_frame());
        garbled.insert_proof(ProofName::vlad(), vec![0xaa, 0xbb]);
        let garbled = garbled.seal().expect("the garbled entry seals");
        let why = Entry::try_from(&garbled.encode_canonical()[..])
            .expect_err("the garbled commit rejects at the wire");
        assert!(
            matches!(why, Error::Entry(EntryError::ProofNotMultisig { ref name }) if name == "vlad"),
            "the garbled commit rejects at the wire: {why:?}"
        );
    }

    /// the address form carries the two prefix octets and the digest
    /// the address of a built entry is one provenance-log-entry CID
    #[test]
    fn test_address_form() {
        let entry = test_entry(Vec::new()).expect("the build carries the entry proof");
        let address = entry.address();
        // the address targets the provenance-log-entry codec, whose
        // multihash carries the 64-octet digest
        assert_eq!(address.codec(), Codec::Cidv1);
        assert_eq!(address.target_codec, Codec::ProvenanceLogEntry);
        assert_eq!(address.hash.as_ref().len(), ENTRY_ADDRESS_DIGEST_LEN);
    }

    /// every entry link is the null CID or one address-form CID, and
    /// each gate rejects on the field it fails
    #[test]
    fn test_entry_link_gates() {
        // the null CID of a genesis entry passes
        assert!(check_link(&Cid::null()).is_ok());
        // one address-form CID passes
        let entry = test_entry(Vec::new()).expect("the build carries the entry proof");
        assert!(check_link(entry.address()).is_ok());

        // one address multihash the test builds
        let multihash_of = |len: usize| {
            let mut builder =
                MultihashBuilder::new(Codec::Blake3).expect("blake3 is a hashing codec");
            builder.update([7u8; 32]);
            builder.output_len(len);
            builder.try_build().expect("the blake3 multihash builds")
        };
        // and one address-form CID over it
        let address = crate::entry::entry_cid(&multihash_of(ENTRY_ADDRESS_DIGEST_LEN))
            .expect("the address CID builds");

        // one non-CID multihash form is no CID at all under multi-cid 0.8:
        // the v0 form admits the sha2-256 dag-pb pair alone, so the
        // 64-octet address multihash rejects at the family decode before
        // the link gate reads it, and the one v0 form the family still
        // decodes rejects at the version gate
        let address_bytes = Vec::<u8>::from(&multihash_of(ENTRY_ADDRESS_DIGEST_LEN));
        assert!(
            Cid::try_decode_from(&address_bytes).is_err(),
            "the address multihash frame is no CID"
        );
        // the v0 multihash wire: the sha2-256 codec, the 32-octet length,
        // and the digest, decoded off the wire because the pqc multi-hash
        // build serves no 32-octet builder
        let mut v0_bytes = vec![0x12u8, 0x20];
        v0_bytes.extend_from_slice(&[7u8; 32]);
        let (cidv0, rest) = Cid::try_decode_from(&v0_bytes).expect("the v0 frame decodes");
        assert!(rest.is_empty(), "the v0 frame ends the wire");
        assert!(
            matches!(check_link(&cidv0), Err(EntryError::InvalidLinkVersion(_))),
            "the CIDv0 link rejects"
        );

        // one target codec outside the provenance-log-entry codec
        // rejects
        let other = multi_cid::cid::Builder::new(Codec::Cidv1)
            .with_target_codec(Codec::DagCbor)
            .with_hash(&multihash_of(ENTRY_ADDRESS_DIGEST_LEN))
            .try_build()
            .expect("the other-target CID builds");
        assert!(
            matches!(
                check_link(&other),
                Err(EntryError::InvalidLinkTargetCodec(_))
            ),
            "the other-target link rejects"
        );

        // one digest outside the address digest length rejects, over a
        // multihash length the build itself serves: 32 octets in the
        // standard build, 48 in the `pqc` build
        let short_len = if cfg!(feature = "pqc") { 48 } else { 32 };
        let short =
            crate::entry::entry_cid(&multihash_of(short_len)).expect("the short CID builds");
        assert!(
            matches!(check_link(&short), Err(EntryError::InvalidLinkDigest(len)) if len == short_len),
            "the short digest rejects"
        );
        assert!(check_link(&address).is_ok());
    }

    /// the proof names parse in the four name forms, and the removed
    /// possession form rejects
    #[test]
    fn test_proof_name_forms_parse() {
        assert_eq!(ProofName::entry().as_str(), ENTRY_PROOF_NAME);
        assert_eq!(ProofName::op_lock(2, 3).as_str(), "op/2/lock/3");
        assert_eq!(ProofName::bind_lock(1, 3).as_str(), "bind/1/lock/3");
        assert_eq!(ProofName::unbind_lock(4, 0).as_str(), "unbind/4/lock/0");
        // the parse accepts the canonical forms and rejects the rest
        for name in ["entry", "op/2/lock/3", "bind/1/lock/3", "unbind/4/lock/0"] {
            ProofName::parse(name).expect("the canonical form parses");
        }
        assert!(ProofName::parse("op/0/lock").is_err());
        assert!(ProofName::parse("entry/x").is_err());
        assert!(ProofName::parse("op/00/lock/0").is_err());
        assert!(ProofName::parse("op/2/possession").is_err());
    }

    /// the build holds the entry proof at the genesis form to the
    /// multisig, and every other form keeps the raw form its provider
    /// carries: the standing root binding types the entry proof at the
    /// decode, whose forms the wire tests hold
    #[test]
    fn test_build_holds_the_entry_proof_to_the_multisig() {
        // the genesis form rejects the foreign entry proof
        let foreign = || BuildInputs {
            bindings: Vec::new(),
            governing: Vec::new(),
            op_signers: Vec::new(),
            change_signers: std::collections::BTreeMap::new(),
            authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
            authorization_signer: vec![7u8; 8],
            entry_proof: Some(vec![0xaa, 0xbb]),
            genesis: true,
        };
        let identity = test_identity();
        let why = Builder::default()
            .with_vlad(&identity.vlad)
            .with_vlad_commit(&identity.commit)
            .with_seqno(&SeqNo::FIRST)
            .try_build(&Kvp::new(), &Kvp::new(), &NullProvider, &foreign())
            .expect_err("the foreign entry proof rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::ProofNotMultisig { .. })),
            "the foreign entry proof rejects: {why:?}"
        );
        // the multisig entry proof builds
        let built = Builder::default()
            .with_vlad(&identity.vlad)
            .with_vlad_commit(&identity.commit)
            .with_seqno(&SeqNo::FIRST)
            .try_build(
                &Kvp::new(),
                &Kvp::new(),
                &NullProvider,
                &BuildInputs {
                    entry_proof: Some(null_multisig_frame()),
                    ..foreign()
                },
            )
            .expect("the multisig entry proof builds");
        assert_eq!(
            built.proof(&ProofName::entry()),
            Some(&null_multisig_frame()[..])
        );
        // a non-genesis build over the standing authorization lock
        // keeps the raw form its provider carries: the build types the
        // genesis form alone, and the standing root binding types the
        // entry proof at the decode
        let built = Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(&SeqNo::FIRST)
            .try_build(
                &Kvp::new(),
                &Kvp::new(),
                &NullProvider,
                &BuildInputs {
                    genesis: false,
                    ..foreign()
                },
            )
            .expect("the raw entry proof keeps its form");
        assert_eq!(built.proof(&ProofName::entry()), Some(&[0xaa, 0xbb][..]));
        // a foreign authorization lock keeps the raw form its op
        // consumes: the typed ingest types the genesis form alone
        Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(&SeqNo::FIRST)
            .try_build(
                &Kvp::new(),
                &Kvp::new(),
                &NullProvider,
                &BuildInputs {
                    authorization_lock: test_lock(),
                    genesis: false,
                    ..foreign()
                },
            )
            .expect("the raw entry proof keeps its form");
    }

    /// the wire holds the entry proof at the genesis form to the
    /// multisig, and the other proof values keep the raw form
    #[test]
    fn test_wire_holds_the_entry_proof_to_the_multisig() {
        let frame = null_multisig_frame();
        // the genesis wire rejects the foreign entry proof
        let wire = hand_wire(Version::CURRENT.as_u64(), &[], &[("entry", &[0xaa, 0xbb])]);
        let why = Entry::try_from(&wire[..]).expect_err("the foreign entry proof rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::ProofNotMultisig { .. })),
            "the foreign entry proof rejects: {why:?}"
        );
        // the genesis wire carries the multisig entry proof
        let wire = hand_wire(Version::CURRENT.as_u64(), &[], &[("entry", &frame)]);
        let (decoded, rest) =
            Entry::try_decode_from(&wire[..]).expect("the multisig entry proof decodes");
        assert_eq!(rest.len(), 0);
        assert_eq!(decoded.proof(&ProofName::entry()), Some(&frame[..]));
        // a proof outside the entry name keeps the raw form: the typed
        // ingest types the entry name alone
        let lock = test_lock();
        let wire = hand_wire(
            Version::CURRENT.as_u64(),
            &[("/keys/secondary", lock)],
            &[("bind/0/lock/0", &[0xaa, 0xbb]), ("entry", &frame)],
        );
        let (decoded, rest) =
            Entry::try_decode_from(&wire[..]).expect("the raw bind proof decodes");
        assert_eq!(rest.len(), 0);
        assert_eq!(
            decoded.proof(&ProofName::bind_lock(0, 0)),
            Some(&[0xaa, 0xbb][..])
        );
    }

    /// one ML-DSA private key, over the seed byte
    ///
    /// The ML-DSA codec mounts in every set, and its secret form names
    /// the private codec the keys rule rejects at the key store.
    #[must_use]
    fn ml_dsa_key_of(seed: u8) -> Multikey {
        multi_key::Builder::new(Codec::MlDsa65Priv)
            .with_key_bytes(&[seed; 32])
            .try_build()
            .expect("the ML-DSA key mints")
    }

    /// the public byte form of one secret key frame
    #[must_use]
    fn public_frame_of(secret: &Multikey) -> Vec<u8> {
        let public = multi_key::ViewBuilder::new(secret)
            .conv()
            .build()
            .expect("the public key view dispatches")
            .to_public_key()
            .expect("the public key derives");
        Vec::from(&public)
    }

    /// the wire holds the keys rule of the staged operations to the
    /// key store forms at the decode, and the readable form keeps it
    #[test]
    fn test_wire_holds_the_keys_ingest() {
        let public = public_frame_of(&ml_dsa_key_of(0x33));
        // one public signing key under /keys/ decodes
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Update(
                Key::try_from(String::from("/keys/secondary")).expect("the path builds"),
                crate::Value::Data(public.clone()),
            )],
            &[],
            &[],
        );
        let (decoded, rest) = Entry::try_decode_from(&wire[..]).expect("the publication decodes");
        assert_eq!(rest.len(), 0);
        assert_eq!(decoded.ops().len(), 1);
        // one byte string that decodes as a multikey outside /keys/
        // rejects
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Update(
                Key::try_from(String::from("/notes/secret")).expect("the path builds"),
                crate::Value::Data(public),
            )],
            &[],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the outside publication rejects");
        assert!(
            matches!(
                &why,
                Error::Proposal(ProposalError::MultikeyOutsideKeysPath { .. })
            ),
            "the outside publication rejects: {why:?}"
        );
        // one byte string at /keys/ that decodes to no multikey rejects
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Update(
                Key::try_from(String::from("/keys/secret")).expect("the path builds"),
                crate::Value::Data(Vec::from([0xde, 0xad])),
            )],
            &[],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the foreign value rejects");
        assert!(
            matches!(
                &why,
                Error::Proposal(ProposalError::KeysPathNotMultikey { .. })
            ),
            "the foreign value rejects: {why:?}"
        );
        // one string value at /keys/ rejects the same way
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Update(
                Key::try_from(String::from("/keys/secret")).expect("the path builds"),
                crate::Value::Str(String::from("a note")),
            )],
            &[],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the string publication rejects");
        assert!(
            matches!(
                &why,
                Error::Proposal(ProposalError::KeysPathNotMultikey { .. })
            ),
            "the string publication rejects: {why:?}"
        );
        // one private key under /keys/ rejects
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Update(
                Key::try_from(String::from("/keys/secret")).expect("the path builds"),
                crate::Value::Data(Vec::from(&ml_dsa_key_of(0x44))),
            )],
            &[],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the private key rejects");
        assert!(
            matches!(
                &why,
                Error::Proposal(ProposalError::KeysPathPrivateKey { .. })
            ),
            "the private key rejects: {why:?}"
        );
        // one key of no signing suite under /keys/ rejects: the plain
        // X25519 key outside the `pqc` profile, whose key view the
        // profile cuts, and the ML-KEM768 key in the `pqc` profile
        #[cfg(not(feature = "pqc"))]
        let kem = multi_key::Builder::new(Codec::X25519Priv)
            .with_key_bytes(&[0x55; 32])
            .try_build()
            .expect("the X25519 key mints");
        #[cfg(feature = "pqc")]
        let kem = multi_key::Builder::new(Codec::Mlkem768Priv)
            .with_key_bytes(&[0x55; 64])
            .try_build()
            .expect("the ML-KEM key mints");
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Update(
                Key::try_from(String::from("/keys/secret")).expect("the path builds"),
                crate::Value::Data(public_frame_of(&kem)),
            )],
            &[],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the non-signing key rejects");
        assert!(
            matches!(
                &why,
                Error::Proposal(ProposalError::KeysPathNotSigningKey { .. })
            ),
            "the non-signing key rejects: {why:?}"
        );
        // a delete under /keys/ rejects, and a delete elsewhere decodes
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Delete(
                Key::try_from(String::from("/keys/old")).expect("the path builds"),
            )],
            &[],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the key delete rejects");
        assert!(
            matches!(&why, Error::Proposal(ProposalError::KeysPathDelete { .. })),
            "the key delete rejects: {why:?}"
        );
    }

    /// the wire holds the KEM rule of the staged operations at the
    /// decode: a KEM public key under /kem/ decodes, and a signing key,
    /// a private key, and a foreign value under /kem/ reject
    #[test]
    fn test_wire_holds_the_kem_ingest() {
        let kem = multi_key::Builder::new(Codec::Mlkem768Priv)
            .with_key_bytes(&[0x55; 64])
            .try_build()
            .expect("the ML-KEM key mints");
        let kem_public = public_frame_of(&kem);
        let path = || Key::try_from(String::from("/kem/encryption")).expect("the path builds");
        // one KEM public key under /kem/ decodes
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Update(path(), crate::Value::Data(kem_public))],
            &[],
            &[],
        );
        let (decoded, rest) =
            Entry::try_decode_from(&wire[..]).expect("the KEM publication decodes");
        assert_eq!(rest.len(), 0);
        assert_eq!(decoded.ops().len(), 1);
        // one private KEM key under /kem/ rejects
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Update(
                path(),
                crate::Value::Data(Vec::from(&kem)),
            )],
            &[],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the private KEM key rejects");
        assert!(
            matches!(
                &why,
                Error::Proposal(ProposalError::KemPathPrivateKey { .. })
            ),
            "the private KEM key rejects: {why:?}"
        );
        // one signing key under /kem/ rejects
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Update(
                path(),
                crate::Value::Data(public_frame_of(&ml_dsa_key_of(0x66))),
            )],
            &[],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the signing key under /kem/ rejects");
        assert!(
            matches!(
                &why,
                Error::Proposal(ProposalError::KemPathNotKemKey { .. })
            ),
            "the signing key under /kem/ rejects: {why:?}"
        );
        // one foreign value under /kem/ rejects
        let wire = hand_ops_wire(
            Version::CURRENT.as_u64(),
            &[crate::Op::Update(
                path(),
                crate::Value::Str(String::from("a note")),
            )],
            &[],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the foreign value under /kem/ rejects");
        assert!(
            matches!(
                &why,
                Error::Proposal(ProposalError::KemPathNotMultikey { .. })
            ),
            "the foreign value under /kem/ rejects: {why:?}"
        );
    }
}
