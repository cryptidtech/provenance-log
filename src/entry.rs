// SPDX-License-Identifier: Apache-2.0

//! The entry of a provenance log
//!
//! An entry is one authenticated state change of the log. The fields sit
//! in the wire in one order: the version, the VLAD slot, the previous
//! link, the lipmaa link, the sequence number, the operations, the lock
//! bindings, and the proofs. The VLAD slot carries the compact VLAD of
//! the log at the genesis entry, and the CID of the VLAD on every entry
//! above it, so the commit bytes ride the genesis entry alone.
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

use crate::error::{EntryError, Error};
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

/// the VLAD slot of one entry
///
/// The genesis entry carries the full compact VLAD of the log, and every
/// entry above the genesis carries the CID of the VLAD alone: the commit
/// bytes the VLAD names ride the [`ProofName::vlad`] proof of the genesis
/// entry, and no entry above it re-carries them. The two forms are
/// disjoint in their leading octets on the wire, and the canonical
/// constructor keys each form to its sequence number, so a genesis entry
/// that carries a CID and a later entry that carries a full VLAD reject
/// alike.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryVlad {
    /// the full compact VLAD of the log, which the genesis entry carries
    Full(Vlad),
    /// the CID of the log VLAD, which every entry above the genesis
    /// carries
    Cid(Cid),
}

impl EntryVlad {
    /// the canonical constructor of one VLAD slot form
    ///
    /// The constructor accepts the full VLAD only at sequence number 0,
    /// and the CID only above it.
    ///
    /// # Errors
    ///
    /// Reports [`EntryError::GenesisCarriesVladCid`] for a CID at the
    /// genesis sequence number, and [`EntryError::LaterEntryCarriesVlad`]
    /// for a full VLAD above it.
    pub fn new(form: Self, seqno: SeqNo) -> Result<Self, EntryError> {
        match (&form, seqno == SeqNo::FIRST) {
            (EntryVlad::Cid(_), true) => Err(EntryError::GenesisCarriesVladCid),
            (EntryVlad::Full(_), false) => Err(EntryError::LaterEntryCarriesVlad),
            _ => Ok(form),
        }
    }
}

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
    /// long lived address for this provenance log
    pub(crate) vlad: EntryVlad,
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
    /// sigil varuint opens the frame and whose trailing bytes the
    /// complete form rejects: the entry decodes as one whole frame, so
    /// two byte forms of one entry never decode.
    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let (entry, rest) = crate::serde::multiformats::entry::parse(bytes)?;
        if !rest.is_empty() {
            return Err(EntryError::TrailingOctets(rest.len()).into());
        }
        Ok((entry, rest))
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
    // the envelope bounds the container, whose complete decode fills
    // the slice: the bytes the container decode leaves inside the
    // envelope are the tail of the container, and the decode names
    // the container rule instead of the proof framing
    let (lock, inner_rest) =
        Multiproof::try_decode_from(inner.as_slice()).map_err(|error| -> Error {
            match error {
                multi_proof::Error::TrailingBytes(loose) => {
                    EntryError::LockContainerTail(loose).into()
                }
                other => other.into(),
            }
        })?;
    if !inner_rest.is_empty() {
        return Err(EntryError::LockContainerTail(inner_rest.len()).into());
    }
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

/// the entry address digest of canonical entry bytes
///
/// The digest is the 64-octet blake3 output under the default build and
/// the SHA2-512 digest under the `fips` build, so the address multihash
/// carries the two multihash prefix octets and a 64-octet digest, 66
/// bytes in total.
///
/// # Errors
///
/// Returns the multihash rejection of the builder.
pub(crate) fn entry_address(canonical: &[u8]) -> Result<Multihash, multi_hash::Error> {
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

/// the CID of one compact VLAD under the entry-address digest rule
///
/// Rule P2: the digest of the canonical multiformats bytes of the VLAD
/// under the entry-address codec, the 64-octet BLAKE3 output under the
/// default build and the SHA2-512 digest under the `fips` build, in one
/// CIDv1 whose target codec is the VLAD sigil. The genesis entry mints
/// its VLAD CID under this rule, and the log compares every entry's
/// carried slot value against it. The null VLAD names no CID, and the
/// comparison carries the option form, whose absence no entry CID
/// equals.
///
/// # Errors
///
/// Reports the multi-vlad rejection of the CID build: the null VLAD
/// names no CID, and the digest and CID build rejections surface
/// unchanged.
pub(crate) fn log_vlad_cid(vlad: &Vlad) -> Result<Cid, Error> {
    #[cfg(feature = "fips")]
    {
        vlad.cid(Codec::Sha2512).map_err(Error::from)
    }
    #[cfg(not(feature = "fips"))]
    {
        vlad.cid(Codec::Blake3).map_err(Error::from)
    }
}

/// the CID of one compact VLAD under the entry-address digest rule of
/// this build
///
/// The value is the slot every entry above the genesis carries and
/// [`Entry::vlad_cid`] returns for either slot form, so an embedder that
/// holds a VLAD alone names its log through the same rule the verify
/// walk applies: the 64-octet BLAKE3 digest of the canonical VLAD bytes
/// under the default build, the SHA2-512 digest under the `fips` build,
/// in one CIDv1 whose target codec is the VLAD sigil.
///
/// # Errors
///
/// Reports the multi-vlad rejection of the CID build: the null VLAD
/// names no CID.
pub fn vlad_cid(vlad: &Vlad) -> Result<Cid, Error> {
    log_vlad_cid(vlad)
}

/// the digest codec the rule pins
///
/// The entry-address digest rule shares its codec with the VLAD CID
/// rule: the 64-octet digest of the default build runs blake3, and the
/// digest of the `fips` build runs sha2-512.
#[must_use]
pub(crate) fn rule_digest_codec() -> Codec {
    #[cfg(feature = "fips")]
    {
        Codec::Sha2512
    }
    #[cfg(not(feature = "fips"))]
    {
        Codec::Blake3
    }
}

/// the VLAD CID one entry carries under the rule
///
/// The genesis entry computes the CID from the full VLAD its slot
/// carries, and every entry above the genesis carries the CID alone, so
/// the comparisons of the log carry one CID form per log. The carried
/// CID whose multihash rides another codec than [`rule_digest_codec`]
/// rejects at the rule even where its bytes name the same VLAD under
/// another digest.
///
/// # Errors
///
/// Reports the multi-vlad rejection of the CID build: a null VLAD names
/// no CID. Reports [`LogError::VladCidCodec`] for a carried CID whose
/// digest codec is not the rule codec.
pub(crate) fn check_entry_vlad_cid(entry: &Entry) -> Result<Cid, Error> {
    let carried = entry.vlad_cid()?;
    let rule = rule_digest_codec();
    let carried_codec = CodecInfo::codec(carried.hash());
    if carried_codec != rule {
        return Err(crate::error::LogError::VladCidCodec(carried_codec).into());
    }
    Ok(carried)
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
    if cid.target_codec() != Codec::ProvenanceLogEntry {
        return Err(EntryError::InvalidLinkTargetCodec(cid.target_codec()));
    }
    if cid.hash().as_ref().len() != ENTRY_ADDRESS_DIGEST_LEN {
        return Err(EntryError::InvalidLinkDigest(cid.hash().as_ref().len()));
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

    /// the VLAD slot of the entry: the full VLAD of the log at the
    /// genesis entry, or the CID of the VLAD above it
    #[must_use]
    pub const fn vlad(&self) -> &EntryVlad {
        &self.vlad
    }

    /// the wire bytes of the VLAD slot
    ///
    /// The genesis entry carries the encoded VLAD, and every later entry
    /// carries the CID bytes of the VLAD, so the wire encoder writes
    /// these bytes as the slot.
    #[must_use]
    pub fn vlad_bytes(&self) -> Vec<u8> {
        match &self.vlad {
            EntryVlad::Full(vlad) => vlad.encode_into(),
            EntryVlad::Cid(cid) => cid.encode_into(),
        }
    }

    /// the CID of the log VLAD under the entry-address digest rule
    ///
    /// The genesis entry computes the CID from the full VLAD it carries,
    /// and every later entry returns the CID it carries, so the value is
    /// one rule CID per log either way.
    ///
    /// # Errors
    ///
    /// Reports the multi-vlad rejection of the CID build: the null VLAD
    /// names no CID.
    pub fn vlad_cid(&self) -> Result<Cid, Error> {
        match &self.vlad {
            EntryVlad::Full(vlad) => log_vlad_cid(vlad),
            EntryVlad::Cid(cid) => Ok(cid.clone()),
        }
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
    pub fn proof_multisig(&self, name: &ProofName) -> Result<Option<multi_sig::Multisig>, Error> {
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
    /// complete. The VLAD slot form follows the sequence number through
    /// the canonical constructor of [`EntryVlad`]: the full VLAD at the
    /// genesis sequence number, and the CID above it.
    ///
    /// # Errors
    ///
    /// Reports the slot-form rejection of [`EntryError`] when the slot
    /// form contradicts the sequence number.
    pub(crate) fn staged(
        version: Version,
        vlad: EntryVlad,
        prev: Cid,
        lipmaa: Cid,
        seqno: SeqNo,
        ops: Vec<Op>,
        locks: Vec<LockBinding>,
    ) -> Result<Self, Error> {
        let vlad = EntryVlad::new(vlad, seqno)?;
        Ok(Self {
            version,
            vlad,
            prev,
            lipmaa,
            seqno,
            ops,
            locks,
            proofs: BTreeMap::new(),
            address: Cid::null(),
        })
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
    /// the combined identity commit the genesis VLAD names
    ///
    /// The genesis build stages the commit as the [`ProofName::vlad`]
    /// proof of the genesis entry, whose bytes the verification decodes
    /// and holds to the digest the VLAD carries. A genesis build without
    /// the commit rejects, and a build above the genesis rejects a
    /// staged commit: no entry above the genome re-carries the commit
    /// bytes.
    pub vlad_commit: Option<Vec<u8>>,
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
            .field("vlad_commit", &self.vlad_commit.is_some())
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
    vlad: Option<EntryVlad>,
    prev: Option<Cid>,
    lipmaa: Option<Cid>,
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
    ///
    /// The build carries the full VLAD at the genesis entry: the slot
    /// form of a later build names the CID through
    /// [`Builder::with_vlad_cid`].
    #[must_use]
    pub fn with_vlad(mut self, vlad: &Vlad) -> Self {
        self.vlad = Some(EntryVlad::Full(vlad.clone()));
        self
    }

    /// Set the CID of the log VLAD, which the builds above the genesis
    /// entry carry
    #[must_use]
    pub fn with_vlad_cid(mut self, cid: &Cid) -> Self {
        self.vlad = Some(EntryVlad::Cid(cid.clone()));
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
            return Err(EntryError::InvalidVersion(version.as_u64()).into());
        }
        let vlad = self.vlad.ok_or(EntryError::MissingVlad)?;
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
        // one proof per required run, plus the entry authorization, and
        // the genesis commit proof at the genesis entry
        let runs = proposal::required_runs(&ops, governing, &bindings);
        let required = runs.len().checked_add(usize::from(inputs.genesis) + 1);
        match required {
            Some(count) if count > MAX_PROOFS_PER_ENTRY => {
                return Err(EntryError::TooManyProofs(count, MAX_PROOFS_PER_ENTRY).into());
            }
            None => {
                return Err(EntryError::TooManyProofs(usize::MAX, MAX_PROOFS_PER_ENTRY).into());
            }
            Some(_) => {}
        }
        // stage the body, with the empty proofs map: the slot form
        // follows the sequence number through the canonical constructor
        let mut staged = Entry::staged(
            version,
            vlad,
            prev,
            lipmaa,
            seqno,
            ops.clone(),
            bindings.clone(),
        )?;
        // the genesis commit proof: the combined identity commit the
        // VLAD names rides the `vlad` proof of the genesis entry, whose
        // bytes the entry proof below commits to and the verification
        // holds to the digest the VLAD carries. No entry above the
        // genesis stages a commit: the exact-proofs rule of the gate
        // rejects the name there.
        if let Some(commit) = inputs.vlad_commit.as_ref() {
            staged.insert_proof(ProofName::vlad(), commit.clone());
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
        BuildInputs, Builder, ENTRY_ADDRESS_DIGEST_LEN, ENTRY_PROOF_NAME, Entry, EntryVlad,
        canonical_address, check_link, log_vlad_cid,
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
    fn null_multisig_frame() -> Vec<u8> {
        let fixed = multi_sig::Builder::new(Codec::EddsaMsig)
            .with_message_bytes(b"null provider")
            .with_signature_bytes(&[0xaa, 0xbb])
            .try_build()
            .expect("the fixed multisig frame builds");
        Vec::from(&fixed)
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

    /// the real vlad of the wire fixtures
    ///
    /// The strict decode of the family rejects the null sentinel at the
    /// structure check, so the wire fixtures carry one real signature:
    /// leaf 0 signs the canonical container message of the test lock,
    /// whose combined commit the structure rules keep. The mint runs
    /// once per test binary, and every call clones the same vlad.
    #[must_use]
    fn test_vlad() -> Vlad {
        use std::sync::OnceLock;
        static VLAD: OnceLock<Vlad> = OnceLock::new();
        VLAD.get_or_init(|| {
            #[cfg(not(feature = "fips"))]
            let codec = Codec::LamportMerkleBlake3512Priv;
            #[cfg(feature = "fips")]
            let codec = Codec::LamportMerkleSha2512Priv;
            let key = multi_key::Builder::new_from_random_bytes_with_depth(
                codec,
                1,
                &mut rand_010::rng(),
            )
            .expect("the vlad key builder stages")
            .try_build()
            .expect("the vlad key mints");
            multi_vlad::Builder::default()
                .with_signing_key(&key)
                .with_message(&crate::wire::vlad_message_bytes(&test_lock()))
                .try_build_advance()
                .expect("the vlad signs")
                .0
                .vlad
        })
        .clone()
    }

    /// one entry built under the null provider, with no ops and the
    /// bindings the test stages
    fn test_entry(bindings: Vec<LockBinding>) -> Result<Entry, Error> {
        Builder::default()
            .with_vlad(&test_vlad())
            .with_seqno(&SeqNo::FIRST)
            .try_build(
                &Kvp::new(),
                &Kvp::new(),
                &NullProvider,
                &BuildInputs {
                    vlad_commit: None,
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
        // the vlad and the null links
        out.extend(test_vlad().encode_into());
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
            EntryVlad::Full(Vlad::default()),
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        )
        .expect("the staged entry stages");
        entry.insert_proof(ProofName::entry(), Vec::new());
        entry.insert_proof(ProofName::bind_lock(0, 0), Vec::new());
        entry.insert_proof(ProofName::op_lock(0, 1), Vec::new());
        let one = entry.seal().expect("the sealed entry digests");
        // ...and its double builds them in the reverse order
        let mut double = Entry::staged(
            Version::CURRENT,
            EntryVlad::Full(Vlad::default()),
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        )
        .expect("the staged entry stages");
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

    /// a later entry carries no full VLAD in its slot
    ///
    /// The 11 model carries the CID of the VLAD above the genesis, and
    /// the CID of the rule form rides at 69 octets, so no VLAD wire
    /// rides a later frame.
    #[test]
    fn test_the_later_entry_slot_carries_the_rule_cid() {
        let vlad_cid = log_vlad_cid(&test_vlad()).expect("the rule CID of the test VLAD mints");
        let later = Entry::staged(
            Version::CURRENT,
            EntryVlad::Cid(vlad_cid),
            Cid::null(),
            Cid::null(),
            SeqNo::new(1),
            Vec::new(),
            Vec::new(),
        )
        .expect("the staged entry stages");
        // the slot form: the CID rule, at 69 octets, whose target codec
        // is the VLAD sigil, and no VLAD wire rides the slot
        assert_eq!(later.vlad_bytes().len(), 69);
        assert_eq!(later.vlad_bytes()[0], 0x01);
        assert_ne!(&later.vlad_bytes()[..2], &[0x87, 0x24]);
        // the genesis form carries the VLAD wire, whose sigil opens the
        // slot
        let genesis = Entry::staged(
            Version::CURRENT,
            EntryVlad::Full(test_vlad()),
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        )
        .expect("the staged entry stages");
        assert_eq!(&genesis.vlad_bytes()[..2], &[0x87, 0x24]);
    }

    /// a genesis entry with a CID in the VLAD slot rejects
    #[test]
    fn test_the_genesis_entry_rejects_the_vlad_cid() {
        let vlad_cid = log_vlad_cid(&test_vlad()).expect("the rule CID of the test VLAD mints");
        let why = Entry::staged(
            Version::CURRENT,
            EntryVlad::Cid(vlad_cid),
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        )
        .expect_err("the genesis entry rejects the VLAD CID in its slot");
        assert!(
            matches!(why, Error::Entry(EntryError::GenesisCarriesVladCid)),
            "the genesis entry rejects the VLAD CID: {why:?}",
        );
    }

    /// a later entry with a full VLAD in the slot rejects
    #[test]
    fn test_the_later_entry_rejects_the_full_vlad() {
        let why = Entry::staged(
            Version::CURRENT,
            EntryVlad::Full(test_vlad()),
            Cid::null(),
            Cid::null(),
            SeqNo::new(1),
            Vec::new(),
            Vec::new(),
        )
        .expect_err("the later entry rejects a full VLAD in its slot");
        assert!(
            matches!(why, Error::Entry(EntryError::LaterEntryCarriesVlad)),
            "the later entry rejects the full VLAD: {why:?}",
        );
    }

    /// a later entry whose CID rides a foreign digest codec rejects at
    /// the rule check of the log identity
    ///
    /// The rule pins one digest codec per build: the log recomputes the
    /// CID of its VLAD over the entry-address codec, so a carried CID
    /// whose multihash rides another codec rejects at the rule even
    /// where its bytes name the same VLAD under another digest.
    #[test]
    fn test_the_later_entry_cid_digest_rule_rejects_the_foreign_codec() {
        #[cfg(not(feature = "fips"))]
        let foreign = {
            test_vlad()
                .cid(Codec::Sha2512)
                .expect("the foreign CID mints")
        };
        #[cfg(feature = "fips")]
        let foreign = {
            test_vlad()
                .cid(Codec::Blake3)
                .expect("the foreign CID mints")
        };
        let later = Entry::staged(
            Version::CURRENT,
            EntryVlad::Cid(foreign),
            Cid::null(),
            Cid::null(),
            SeqNo::new(1),
            Vec::new(),
            Vec::new(),
        )
        .expect("the foreign entry stages");
        let why = super::check_entry_vlad_cid(&later)
            .expect_err("the foreign digest codec rejects at the rule");
        assert!(
            matches!(why, Error::Log(crate::error::LogError::VladCidCodec(_))),
            "the foreign digest codec rejects at the rule: {why:?}",
        );
    }

    /// the wire carrying the same proof name twice rejects at the
    /// canonical framing of the proofs map
    ///
    /// The proofs map carries one proof per name, so the wire that
    /// frames one name twice re-encodes to a different entry, and the
    /// duplicate rejects at the canonical rule.
    #[test]
    fn test_the_duplicate_proof_name_rejects_the_canonical_wire() {
        let wire = hand_ops_wire(
            9,
            &[],
            &[],
            &[
                ("vlad", b"first".as_slice()),
                ("vlad", b"second".as_slice()),
            ],
        );
        let why = Entry::try_decode_from(&wire).expect_err("the duplicate proof name rejects");
        assert!(
            matches!(
                why,
                Error::Entry(EntryError::UnorderedProofs | EntryError::NonCanonicalEncoding)
            ),
            "the duplicate proof name rejects closed: {why:?}",
        );
    }

    /// the slot forms mint one VLAD CID over the entry-address digest
    /// rule: the genesis form computes it from the full VLAD, and the
    /// later form carries it
    #[test]
    fn test_the_slot_forms_agree_on_one_vlad_cid() {
        let vlad_cid = log_vlad_cid(&test_vlad()).expect("the rule CID of the test VLAD mints");
        let genesis = Entry::staged(
            Version::CURRENT,
            EntryVlad::Full(test_vlad()),
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        )
        .expect("the staged entry stages");
        let later = Entry::staged(
            Version::CURRENT,
            EntryVlad::Cid(vlad_cid.clone()),
            Cid::null(),
            Cid::null(),
            SeqNo::new(1),
            Vec::new(),
            Vec::new(),
        )
        .expect("the staged entry stages");
        assert_eq!(
            genesis.vlad_cid().expect("the genesis rule CID computes"),
            later.vlad_cid().expect("the later rule CID carries")
        );
        // the public rule over a bare VLAD names the same CID, and the
        // null VLAD names none
        assert_eq!(
            super::vlad_cid(&test_vlad()).expect("the public rule CID mints"),
            vlad_cid
        );
        assert!(
            super::vlad_cid(&Vlad::default()).is_err(),
            "the null VLAD names no CID"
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
            9,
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
            9,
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
            let wire = hand_wire(9, &[(path, lock.clone())], &[]);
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
        let wire = hand_wire(9, &[("/keys/", lock.clone())], &[("bind/01/lock/0", b"")]);
        let why = Entry::try_from(&wire[..]).expect_err("the leading zero rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::InvalidProofName)),
            "the leading zero rejects: {why:?}"
        );
        // an unknown form rejects
        let wire = hand_wire(9, &[("/keys/", lock.clone())], &[("keys/primary", b"")]);
        let why = Entry::try_from(&wire[..]).expect_err("the unknown form rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::InvalidProofName)),
            "the unknown form rejects: {why:?}"
        );
        // the retired possession form names no form
        let wire = hand_wire(9, &[("/keys/", lock.clone())], &[("op/7/possession", b"")]);
        let why = Entry::try_from(&wire[..]).expect_err("the retired form rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::InvalidProofName)),
            "the retired form rejects: {why:?}"
        );
        // a lock run of an op outside the entry rejects
        let wire = hand_wire(9, &[("/keys/", lock.clone())], &[("op/7/lock/0", b"")]);
        let why = Entry::try_from(&wire[..]).expect_err("the op index rejects");
        let Error::Entry(EntryError::ProofIndexOutOfRange { name }) = why else {
            panic!("the op index rejects with its own error: {why:?}");
        };
        assert_eq!(name, "op/7/lock/0");
        // a bind index outside the bindings rejects
        let wire = hand_wire(9, &[("/keys/", lock.clone())], &[("bind/1/lock/0", b"")]);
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
            9,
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
            9,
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

    /// the address form carries the two prefix octets and the digest
    /// the address of a built entry is one provenance-log-entry CID
    #[test]
    fn test_address_form() {
        let entry = test_entry(Vec::new()).expect("the build carries the entry proof");
        let address = entry.address();
        // the address targets the provenance-log-entry codec, whose
        // multihash carries the 64-octet digest
        assert_eq!(address.codec(), Codec::Cidv1);
        assert_eq!(address.target_codec(), Codec::ProvenanceLogEntry);
        assert_eq!(address.hash().as_ref().len(), ENTRY_ADDRESS_DIGEST_LEN);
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

        // the bare multihash frame carries no version: the link frame
        // opens with the version codec, so the multihash bytes alone
        // reject at the frame
        let address_bytes = Vec::<u8>::from(&multihash_of(ENTRY_ADDRESS_DIGEST_LEN));
        let why =
            Cid::try_decode_from(&address_bytes).expect_err("the bare multihash frame rejects");
        assert!(
            matches!(
                why,
                multi_cid::Error::Cid(multi_cid::CidError::UnknownCidVersion)
            ),
            "the bare multihash frame rejects: {why:?}"
        );

        // and the v0 frame carries the sha2-256 hash: the multiformats
        // bytes of the multihash alone are the v0 form, whose link
        // rejects at the version codec the rule names
        let mut sha2_frame = Vec::new();
        u64::from(Codec::Sha2256).encode_into_buffer(&mut sha2_frame);
        32_u64.encode_into_buffer(&mut sha2_frame);
        sha2_frame.extend_from_slice(&[7u8; 32]);
        let (v0, rest) = Cid::try_decode_from(&sha2_frame).expect("the v0 frame decodes");
        assert!(rest.is_empty(), "the v0 frame ends the wire");
        assert!(
            matches!(check_link(&v0), Err(EntryError::InvalidLinkVersion(_))),
            "the v0 link rejects at its version codec"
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
            vlad_commit: None,
            bindings: Vec::new(),
            governing: Vec::new(),
            op_signers: Vec::new(),
            change_signers: std::collections::BTreeMap::new(),
            authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
            authorization_signer: vec![7u8; 8],
            entry_proof: Some(vec![0xaa, 0xbb]),
            genesis: true,
        };
        let why = Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(&SeqNo::FIRST)
            .try_build(&Kvp::new(), &Kvp::new(), &NullProvider, &foreign())
            .expect_err("the foreign entry proof rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::ProofNotMultisig { .. })),
            "the foreign entry proof rejects: {why:?}"
        );
        // the multisig entry proof builds
        let built = Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(&SeqNo::FIRST)
            .try_build(
                &Kvp::new(),
                &Kvp::new(),
                &NullProvider,
                &BuildInputs {
                    vlad_commit: None,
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
                    vlad_commit: None,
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
                    vlad_commit: None,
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
