// SPDX-License-Identifier: Apache-2.0

//! The entry of a provenance log
//!
//! An entry is one authenticated state change of the log. The fields sit
//! in the wire in one order: the version, the VLAD, the previous link, the
//! lipmaa link, the sequence number, the operations, the lock bindings,
//! and the proofs.
//!
//! The lock bindings are the full binding set of the log after the entry,
//! in ascending path order, with one binding per path. The binding at the
//! root is the standing entry-authorization binding, and the other
//! bindings are the per-path verifier containers the governing lists
//! bind. The proofs are the proof data of the runs the acceptance gate
//! evaluates, keyed by one validated [`ProofName`](crate::lock::ProofName).
//!
//! Three canonical encodings serve the runs of the log:
//!
//! - [`Entry::encode_canonical`] is the complete wire, including the
//!   proofs.
//! - [`Entry::encode_without_proof`] drops one named proof from the
//!   proofs map. The `/entry` value is this wire with the
//!   [`ENTRY_PROOF_NAME`] name dropped, so the entry proof commits to
//!   every other proof without committing to itself.
//! - [`Entry::encode_body`] stops before the proofs section. The
//!   `/ctx/entry/body` value is this wire.
//!
//! The entry address is the 64-octet multihash digest of
//! [`Entry::encode_canonical`]. The previous link and the lipmaa link
//! carry the same address form, and the null link of a genesis entry is
//! the null multihash.
//!
//! The build order of one entry runs at
//! `Builder::try_build`: the possession proof of each key-writing op,
//! then the op and binding runs of the governing bindings, then the
//! entry-authorization prover run over the entry that carries every
//! other proof.

use crate::error::{EntryError, Error};
use crate::key::Key;
use crate::limits::{MAX_LOCKS_PER_ENTRY, MAX_OPS_PER_ENTRY, MAX_PROOF_SIZE, MAX_PROOFS_PER_ENTRY};
use crate::lock::{LockBinding, ProofName};
use crate::op::Op;
use crate::pairs::Kvp;
use crate::proof::Multiproof;
use crate::proposal;
use crate::provider::{self, PassDetailled};
use crate::types::{SeqNo, Version};
use core::cmp::Ordering;
use core::fmt;
use multi_base::Base;
use multi_codec::Codec;
use multi_hash::{Builder as MultihashBuilder, Multihash};
use multi_proof::{Context, CryptoProvider, Stack};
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
/// The operations apply to the name-value store. The lock bindings are
/// the full binding set of the log after the entry, one binding per name
/// path, in ascending path order. The proofs map holds the proof data of
/// the runs the acceptance gate evaluates, named after the run forms of
/// [`ProofName`](crate::lock::ProofName).
///
/// The bindings and the proofs of an entry never name keys or handles of
/// the provider, so a complete entry is public data.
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
    /// operations on the name-value store in this entry
    pub(crate) ops: Vec<Op>,
    /// the full binding set of the log after the entry, in ascending
    /// path order
    pub(crate) locks: Vec<LockBinding>,
    /// the proof data of the runs, keyed by one validated proof name
    pub(crate) proofs: BTreeMap<ProofName, Vec<u8>>,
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
            wire_count(name.as_str().len()).encode_into_buffer(v);
            v.extend_from_slice(name.as_str().as_bytes());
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
        // decode the version: the wire of an earlier version carries a
        // different lock section, so every version outside the current
        // one rejects closed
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
        // decode the number of lock bindings and the bindings, in
        // ascending path order
        let (num_locks, rest) = u64::try_decode_from(ptr)?;
        let num_locks = wire_len(num_locks, MAX_LOCKS_PER_ENTRY)
            .map_err(|count| EntryError::TooManyLocks(count, MAX_LOCKS_PER_ENTRY))?;
        let mut ptr = rest;
        let mut locks: Vec<LockBinding> = Vec::new();
        for _ in 0..num_locks {
            let (path, rest) = Key::try_decode_from(ptr)?;
            // the canonical binding list encodes in ascending path order
            // with one binding per path, so a descent, a repeat, and a
            // duplicate path all reject
            if let Some(previous) = locks.last()
                && &path <= previous.path()
            {
                return Err(EntryError::UnsortedBindings.into());
            }
            // the frame bounds the container, whose strict decode fills
            // the slice, and the constructor rejects the reserved paths
            let (container, rest) = container_of_frame(rest)?;
            let binding = LockBinding::new(path, container)?;
            locks.push(binding);
            ptr = rest;
        }
        // decode the number of proofs and the proofs, in ascending name
        // order
        let (num_proofs, rest) = u64::try_decode_from(ptr)?;
        let num_proofs = wire_len(num_proofs, MAX_PROOFS_PER_ENTRY)
            .map_err(|count| EntryError::TooManyProofs(count, MAX_PROOFS_PER_ENTRY))?;
        let mut ptr = rest;
        let mut proofs = BTreeMap::new();
        let mut previous_name: Option<ProofName> = None;
        for _ in 0..num_proofs {
            let (name_bytes, rest) = Varbytes::try_decode_from(ptr)?;
            let name = String::from_utf8(name_bytes.to_inner())?;
            // every name is one validated proof-name form
            let name = ProofName::parse(&name).map_err(|_| EntryError::InvalidProofName)?;
            // the names encode in ascending name order
            if let Some(previous) = previous_name.as_ref()
                && &name <= previous
            {
                return Err(EntryError::UnorderedProofs.into());
            }
            // the op index and the added binding index name the entry, so
            // an index outside the entry rejects
            if let Some(index) = name.op_index()
                && index >= num_ops
            {
                return Err(EntryError::ProofIndexOutOfRange {
                    name: name.as_str().to_owned(),
                }
                .into());
            }
            if let Some(index) = name.bind_index()
                && index >= num_locks
            {
                return Err(EntryError::ProofIndexOutOfRange {
                    name: name.as_str().to_owned(),
                }
                .into());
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

/// the framed lock container that follows one binding path, with the
/// decoding rest
///
/// # Errors
///
/// Returns the decode error of the container, whose strict decode bounds
/// its own slice inside the frame.
fn container_of_frame(bytes: &[u8]) -> Result<(Multiproof, &[u8]), Error> {
    let (frame, rest) = Varbytes::try_decode_from(bytes)?;
    let inner = frame.to_inner();
    let (lock, _) = Multiproof::try_decode_from(inner.as_slice())?;
    Ok((lock, rest))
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
    /// The `/entry` value of the reserve names is this wire with the
    /// [`ENTRY_PROOF_NAME`] name dropped, so the entry proof commits to
    /// the other proofs without committing to itself.
    #[must_use]
    pub fn encode_without_proof(&self, exclude: Option<&ProofName>) -> Vec<u8> {
        let mut out = Vec::new();
        let proofs = self
            .proofs
            .iter()
            .filter(|(name, _)| Some(*name) != exclude);
        let counts = proofs.clone().count();
        self.encode_body_into(&mut out);
        wire_count(counts).encode_into_buffer(&mut out);
        for (name, proof_bytes) in proofs {
            wire_count(name.as_str().len()).encode_into_buffer(&mut out);
            out.extend_from_slice(name.as_str().as_bytes());
            wire_count(proof_bytes.len()).encode_into_buffer(&mut out);
            out.extend_from_slice(proof_bytes);
        }
        out
    }

    /// the canonical wire to and including the bindings, with no proofs
    /// section
    ///
    /// The `/ctx/entry/body` value is this wire. It carries the version,
    /// the VLAD, the links, the sequence number, the operations, and the
    /// lock bindings.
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
        // add in the number of bindings and the bindings, in ascending
        // path order
        wire_count(self.locks.len()).encode_into_buffer(out);
        self.locks.iter().for_each(|binding| {
            binding.path().encode_into_buffer(out);
            let container = binding.lock().encode();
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
            address: Multihash::default(),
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
        self.address = entry_address(&canonical)?;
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
    /// A genesis entry passes an empty list, because the genesis lock of
    /// the VLAD plays the binding role at `/` through
    /// `authorization_lock`.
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
    /// The build stages the body, runs the possession proof of every
    /// key-writing op, runs the governing bindings over the op and
    /// binding targets, and runs the authorization prover last over the
    /// entry that carries every other proof, so the entry proof commits
    /// to every other proof. The build then seals the complete entry with
    /// its address.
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
            return Err(EntryError::InvalidVersion(version.as_u64() as usize).into());
        }
        let vlad = self.vlad.ok_or(EntryError::MissingVlad)?;
        let seqno = self.seqno.unwrap_or(SeqNo::FIRST);
        let prev = self.prev.map_or_else(null_link, Vec::from);
        let lipmaa = self.lipmaa.map_or_else(null_link, Vec::from);
        if self.ops.len() > MAX_OPS_PER_ENTRY {
            return Err(EntryError::TooManyOps(self.ops.len(), MAX_OPS_PER_ENTRY).into());
        }
        if inputs.bindings.len() > MAX_LOCKS_PER_ENTRY {
            return Err(
                EntryError::TooManyLocks(inputs.bindings.len(), MAX_LOCKS_PER_ENTRY).into(),
            );
        }
        // the keys rule holds over the staged operations
        let ops = self.ops;
        proposal::check_keys_rule(&ops)?;
        // the canonical binding list: one binding per path, ascending
        let bindings = LockBinding::canonical(inputs.bindings.clone())?;
        // stage the body, with the empty proofs map
        let mut staged = Entry::staged(version, vlad, prev, lipmaa, seqno, ops.clone(), bindings);
        // the body the possession challenges derive from never changes
        // after the staging, because the body carries no proof
        let body = staged.encode_body();
        // every run starts from the empty stack the run owns: the
        // interpreter replaces the caller stack with an empty one
        let mut stack = Stack::new();
        // run the possession proof of every key publication, in op order
        for (index, op) in ops.iter().enumerate() {
            if proposal::key_publication(op).is_none() {
                continue;
            }
            let Some(handle) = inputs.op_signers.get(index).and_then(Option::as_ref) else {
                return Err(crate::context::EvalError::UnresolvedReference {
                    name: String::from("signer"),
                }
                .into());
            };
            let challenge = provider::possession_challenge(&body, index)?;
            let proof_bytes = provider
                .prove_possession(provider::POSSESSION_CONTEXT, &challenge, handle)
                .map_err(|error| crate::context::EvalError::Provider {
                    source: Box::new(error),
                })?;
            staged.insert_proof(ProofName::op_possession(index), proof_bytes);
        }
        // run the governing bindings over the op and binding targets
        for run in proposal::required_runs(staged.ops(), &inputs.governing, staged.locks()) {
            let signer = inputs.change_signers.get(&run.binding).cloned();
            let op = run.op.and_then(|index| staged.ops().get(index));
            let context = crate::context::BindingContext::new(
                &mut stack,
                committed,
                proposed,
                &staged,
                inputs.governing[run.binding].lock(),
                run.name.clone(),
                op,
                provider,
                multi_transcript::TranscriptRole::Prover,
                signer,
            )?;
            let proof_bytes = proof_of(context)?;
            staged.insert_proof(run.name, proof_bytes);
        }
        // run the authorization prover last, over the entry that carries
        // every other proof
        let signer = Some(inputs.authorization_signer.clone());
        let outcome = if inputs.genesis {
            let vlad_multisig = proposal::vlad_multisig_bytes(&staged.vlad_bytes())?;
            crate::context::GenesisContext::new(
                &mut stack,
                committed,
                proposed,
                &staged,
                &inputs.authorization_lock,
                vlad_multisig,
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
        let proof_bytes = proof_bytes_of(outcome)?;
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
    use super::{
        BuildInputs, Builder, ENTRY_ADDRESS_LEN, ENTRY_PROOF_NAME, Entry, canonical_address,
        entry_link, null_link, wire_count,
    };
    use crate::error::Error;
    use crate::key::Key;
    use crate::lock::{LockBinding, ProofName};
    use crate::pairs::Kvp;
    use crate::proof::{Family, Multiproof, Purpose};
    use crate::transcripts::ENTRY_AUTHORIZATION_LOCK;
    use crate::types::{SeqNo, Version};
    use core::fmt;
    use multi_codec::Codec;
    use multi_hash::Multihash;
    use multi_proof::{CryptoProvider, MpcithInputs, PublicValue, Verdict};
    use multi_trait::{EncodeInto, EncodeIntoBuffer, TryDecodeFrom};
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
                    genesis: false,
                },
            )
    }

    /// the wire form of one entry the test hand-builds, with the binding
    /// and proof sections the test names
    fn hand_wire(
        version: u64,
        bindings: &[(&str, Multiproof)],
        proofs: &[(&str, &[u8])],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        // the sigil and the version
        u64::from(Codec::ProvenanceLogEntry).encode_into_buffer(&mut out);
        version.encode_into_buffer(&mut out);
        // the vlad and the null links
        out.extend(Vlad::default().encode_into());
        out.extend_from_slice(&null_link());
        out.extend_from_slice(&null_link());
        // the seqno and the empty ops
        SeqNo::FIRST.as_u64().encode_into_buffer(&mut out);
        wire_count(0).encode_into_buffer(&mut out);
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

    /// a built entry carries the entry proof and the address of its
    /// complete canonical wire
    #[test]
    fn test_build_carries_the_locks_and_the_address() {
        let entry = test_entry(Vec::new()).expect("the build carries the entry proof");
        assert_eq!(entry.locks().len(), 0);
        assert_eq!(entry.proof(&ProofName::entry()), Some(&[0xaa, 0xbb][..]));
        assert_eq!(entry.ops().len(), 0);
        assert!(entry.proof(&ProofName::op_possession(0)).is_none());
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
        assert_eq!(canonical.len(), body.len() + 10);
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
            Vlad::default(),
            null_link(),
            null_link(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        );
        entry.insert_proof(ProofName::entry(), Vec::new());
        entry.insert_proof(ProofName::op_possession(0), Vec::new());
        entry.insert_proof(ProofName::op_lock(0, 1), Vec::new());
        let one = entry.seal().expect("the sealed entry digests");
        // ...and its double builds them in the reverse order
        let mut double = Entry::staged(
            Version::CURRENT,
            Vlad::default(),
            null_link(),
            null_link(),
            SeqNo::FIRST,
            Vec::new(),
            Vec::new(),
        );
        double.insert_proof(ProofName::op_lock(0, 1), Vec::new());
        double.insert_proof(ProofName::op_possession(0), Vec::new());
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
                ProofName::entry().to_string(),
                ProofName::op_lock(0, 1).to_string(),
                ProofName::op_possession(0).to_string(),
            ]
        );
        assert_eq!(
            one.proofs()
                .map(|(name, _)| String::from(name.as_str()))
                .collect::<Vec<String>>(),
            names
        );
    }

    /// the wire of the version 5 model rejects an earlier version
    #[test]
    fn test_version_4_wire_rejects() {
        let wire = hand_wire(4, &[], &[]);
        let why = Entry::try_from(&wire[..]).expect_err("the version 4 wire rejects");
        assert!(
            matches!(
                why,
                Error::Entry(crate::error::EntryError::InvalidVersion(4))
            ),
            "the version 4 wire rejects: {why:?}"
        );
    }

    /// the binding list of the wire rejects a descent and a duplicate
    /// path
    #[test]
    fn test_unsorted_and_duplicate_bindings_reject() {
        let lock = test_lock();
        // one descent, which the ascending order rejects
        let wire = hand_wire(
            5,
            &[("/keys/b", lock.clone()), ("/keys/a", lock.clone())],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the descending list rejects");
        assert!(
            matches!(
                why,
                Error::Entry(crate::error::EntryError::UnsortedBindings)
            ),
            "the descending list rejects: {why:?}"
        );
        // one repeated path, which the same order check rejects
        let wire = hand_wire(
            5,
            &[("/keys/a", lock.clone()), ("/keys/a", lock.clone())],
            &[],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the repeated path rejects");
        assert!(
            matches!(
                why,
                Error::Entry(crate::error::EntryError::UnsortedBindings)
            ),
            "the repeated path rejects: {why:?}"
        );
    }

    /// the binding list of the wire rejects a binding on a reserved path
    #[test]
    fn test_reserved_binding_path_rejects() {
        let lock = test_lock();
        for path in ["/version/one", "/ctx/one", "/ops/0"] {
            let wire = hand_wire(5, &[(path, lock.clone())], &[]);
            let why = Entry::try_from(&wire[..]).expect_err("the reserved path rejects");
            let Error::Entry(crate::error::EntryError::ReservedBindingPath { path: reserved }) =
                why
            else {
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
        let wire = hand_wire(5, &[("/keys/", lock.clone())], &[("bind/01/lock/0", b"")]);
        let why = Entry::try_from(&wire[..]).expect_err("the leading zero rejects");
        assert!(
            matches!(
                why,
                Error::Entry(crate::error::EntryError::InvalidProofName)
            ),
            "the leading zero rejects: {why:?}"
        );
        // an unknown form rejects
        let wire = hand_wire(5, &[("/keys/", lock.clone())], &[("keys/primary", b"")]);
        let why = Entry::try_from(&wire[..]).expect_err("the unknown form rejects");
        assert!(
            matches!(
                why,
                Error::Entry(crate::error::EntryError::InvalidProofName)
            ),
            "the unknown form rejects: {why:?}"
        );
        // a possession name of an op outside the entry rejects
        let wire = hand_wire(5, &[("/keys/", lock.clone())], &[("op/7/possession", b"")]);
        let why = Entry::try_from(&wire[..]).expect_err("the op index rejects");
        let Error::Entry(crate::error::EntryError::ProofIndexOutOfRange { name }) = why else {
            panic!("the op index rejects with its own error: {why:?}");
        };
        assert_eq!(name, "op/7/possession");
        // a bind index outside the bindings rejects
        let wire = hand_wire(5, &[("/keys/", lock.clone())], &[("bind/1/lock/0", b"")]);
        let why = Entry::try_from(&wire[..]).expect_err("the bind index rejects");
        assert!(
            matches!(
                why,
                Error::Entry(crate::error::EntryError::ProofIndexOutOfRange { .. })
            ),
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
            5,
            &[("/keys/", lock.clone())],
            &[
                (ProofName::entry().as_str(), b""),
                (ProofName::bind_lock(0, 0).as_str(), b""),
            ],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the descending names reject");
        assert!(
            matches!(why, Error::Entry(crate::error::EntryError::UnorderedProofs)),
            "the descending names reject: {why:?}"
        );
        // one repeated name rejects on the same order rule
        let wire = hand_wire(
            5,
            &[("/keys/", lock.clone())],
            &[
                (ProofName::entry().as_str(), b""),
                (ProofName::entry().as_str(), b""),
            ],
        );
        let why = Entry::try_from(&wire[..]).expect_err("the repeated name rejects");
        assert!(
            matches!(why, Error::Entry(crate::error::EntryError::UnorderedProofs)),
            "the repeated name rejects: {why:?}"
        );
    }

    /// the address form carries the two prefix octets and the digest
    #[test]
    fn test_address_form() {
        let entry = test_entry(Vec::new()).expect("the build carries the entry proof");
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

    /// the proof names parse in the five name forms
    #[test]
    fn test_proof_name_forms_parse() {
        assert_eq!(ProofName::entry().as_str(), ENTRY_PROOF_NAME);
        assert_eq!(ProofName::op_lock(2, 3).as_str(), "op/2/lock/3");
        assert_eq!(ProofName::op_possession(2).as_str(), "op/2/possession");
        assert_eq!(ProofName::bind_lock(1, 3).as_str(), "bind/1/lock/3");
        assert_eq!(ProofName::unbind_lock(4, 0).as_str(), "unbind/4/lock/0");
        // the parse accepts the canonical forms and rejects the rest
        for name in [
            "entry",
            "op/2/lock/3",
            "op/2/possession",
            "bind/1/lock/3",
            "unbind/4/lock/0",
        ] {
            ProofName::parse(name).expect("the canonical form parses");
        }
        assert!(ProofName::parse("op/0/lock").is_err());
        assert!(ProofName::parse("entry/x").is_err());
        assert!(ProofName::parse("op/00/lock/0").is_err());
    }
}
