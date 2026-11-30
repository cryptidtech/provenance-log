// SPDX-License-Identifier: Apache-2.0
use crate::{error::EntryError, Error, Key, Op, SeqNo, Value, Version};
use core::fmt;
use multi_base::Base;
use multi_codec::Codec;
use multi_hash::{mh, EncodedMultihash};
use multi_proof::Multiproof;
use multi_trait::{EncodeInto, EncodeIntoBuffer, Null as _, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varbytes, Varuint};
use multi_vlad::Vlad;
use once_cell::sync::OnceCell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

/// the multicodec sigil for a provenance entry
pub const SIGIL: Codec = Codec::ProvenanceLogEntry;

/// the current version of provenance entries this supports
pub const ENTRY_VERSION: u64 = 2;

/// the list of keys for the fields in an entry
///
/// Note: individual proofs are accessed via dynamic `/proofs/<name>` paths,
/// not through this static list.
pub const ENTRY_FIELDS: &[&str] = &[
    "/entry/",
    "/entry/version",
    "/entry/vlad",
    "/entry/prev",
    "/entry/lipmaa",
    "/entry/seqno",
    "/entry/ops",
    "/entry/unlock",
];

/// a base encoded provenance entry
pub type EncodedEntry = BaseEncoded<Entry>;

/// An Entry represents a single state change in a provenance log
///
/// Each entry contains:
/// - **Operations** (`ops`): State mutations (create, update, delete) on the virtual key-value namespace
/// - **Lock Containers** (`locks`): The verifier multiproof containers that authorize future entries
/// - **Unlock Container** (`unlock`): A prover multiproof container that proves authorization from the previous entry
/// - **Proof** (`proof`): Cryptographic proof data (signatures, ZK proofs, hash preimages) used by the containers
/// - **Links**: The multihash references to previous entries and lipmaa back-links
///
/// # Verification Process
///
/// When an entry is verified:
/// 1. The unlock container is an explicit prover multiproof container whose
///    push-only prover program records the deposit table
/// 2. The lock containers run over the deposit through the multi-proof
///    executor's two-stage pairing: the verifier run opens the deposit
///    fail-closed as its first instruction and re-traces its own absorb
///    history
/// 3. If verification succeeds, the entry's operations are applied to the key-value store
/// 4. The entry's lock containers become the authorization for the next entry
///
/// # Thread Safety
///
/// `Entry` is `Send + Sync`. The internal `cached_address` field uses `OnceCell` for
/// thread-safe lazy initialization of the computed address.
///
/// # Builder Pattern
///
/// Entries should be constructed using the [`Builder`] pattern, which ensures all required
/// fields are present and handles proof generation:
///
/// ```rust,no_run
/// use multi_proof::Multiproof;
/// use multi_trait::Null as _;
/// use multi_vlad::Vlad;
/// use provenance_log::{Entry, entry, Op, SeqNo, Key, Value};
///
/// let vlad = Vlad::default();
/// let entry = entry::Builder::default()
///     .with_vlad(&vlad)
///     .with_seqno(SeqNo::FIRST)
///     .with_unlock(&Multiproof::null())
///     .add_op(&Op::Update(
///         Key::try_from("/data").unwrap(),
///         Value::Str("value".into())
///     ))
///     .try_build(|entry| {
///         // Generate named proofs (signatures, etc.) from the entry
///         Ok(std::collections::BTreeMap::new())
///     })
///     .unwrap();
/// ```
///
/// # Examples
///
/// Accessing entry data:
///
/// ```rust,no_run
/// # use provenance_log::{Entry, SeqNo};
/// # let entry = Entry::default();
/// // Get the sequence number
/// let seqno: SeqNo = entry.seqno();
///
/// // Get the content address of this entry
/// let link = entry.address();
///
/// // Iterate over operations
/// for op in entry.ops() {
///     println!("Operation: {:?}", op);
/// }
///
/// // Get the entry's branch context (longest common key prefix)
/// let context = entry.context();
/// ```
#[derive(Clone, Eq, PartialEq)]
pub struct Entry {
    /// the entry version
    pub(crate) version: Version,
    /// long lived address for this provenance log
    pub(crate) vlad: Vlad,
    /// the multihash link of the previous entry
    pub(crate) prev: Multihash,
    /// lipmaa link provides O(log n) traversal between entries
    pub(crate) lipmaa: Multihash,
    /// sequence numbering of entries
    pub(crate) seqno: SeqNo,
    /// operations on the namespace in this entry
    pub(crate) ops: Vec<Op>,
    /// the verifier multiproof containers associated with keys
    pub(crate) locks: Vec<Multiproof>,
    /// the prover multiproof container that unlocks this entry, must include
    /// all fields except itself
    pub(crate) unlock: Multiproof,
    /// named proofs that this entry is valid. each proof is a named cryptographic
    /// proof (digital signature, zkp, hash preimage, etc.) referenced by the lock
    /// containers of the previous Entry.
    /// this data is generated using the Entry Builder by passing a closure to
    /// the `try_build` function that gets called with the complete serialized
    /// Entry to generate this data.
    pub(crate) proofs: BTreeMap<String, Vec<u8>>,
    /// Cached content address to avoid recomputation (not serialized)
    pub(crate) cached_address: OnceCell<Multihash>,
}

/// the canonical multihash link type of the entries
///
/// Every entry link is a plain multihash over the target entry's canonical
/// bytes: the null link is [`Multihash::default()`], and the null encoding
/// is the two-octet identity form.
pub use multi_hash::Multihash;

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

impl From<Entry> for Vec<u8> {
    fn from(val: Entry) -> Self {
        let mut v = Vec::default();
        val.encode_into_buffer(&mut v);
        v
    }
}

impl EncodeIntoBuffer for Entry {
    fn encode_into_buffer(&self, v: &mut Vec<u8>) {
        // add in the entry sigil
        u64::from(SIGIL).encode_into_buffer(v);
        // add in the version
        Varuint(self.version.as_u64()).encode_into_buffer(v);
        // add in the vlad
        self.vlad.encode_into_buffer(v);
        // add in the prev link, the canonical multihash encoding
        v.extend_from_slice(&Vec::from(&self.prev));
        // add in the lipmaa link, the canonical multihash encoding
        v.extend_from_slice(&Vec::from(&self.lipmaa));
        // add in the seqno
        Varuint(self.seqno.as_u64()).encode_into_buffer(v);
        // add in the number of ops
        Varuint(self.ops.len()).encode_into_buffer(v);
        // add in the ops
        self.ops.iter().for_each(|op| op.encode_into_buffer(v));
        // first add the number of locks
        Varuint(self.locks.len()).encode_into_buffer(v);
        // add in the lock containers, each one a canonical multiproof
        self.locks
            .iter()
            .for_each(|lock| v.extend_from_slice(&Vec::from(lock.clone())));
        // add in the unlock container
        v.extend_from_slice(&Vec::from(self.unlock.clone()));
        // add in the proofs map
        Varuint(self.proofs.len()).encode_into_buffer(v);
        for (name, sig_bytes) in &self.proofs {
            name.len().encode_into_buffer(v);
            v.extend_from_slice(name.as_bytes());
            sig_bytes.len().encode_into_buffer(v);
            v.extend_from_slice(sig_bytes);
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

impl<'a> TryFrom<&'a [u8]> for Entry {
    type Error = Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (pe, _) = Self::try_decode_from(bytes)?;
        Ok(pe)
    }
}

impl<'a> TryDecodeFrom<'a> for Entry {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // decode the sigil
        let (sigil, ptr) = Codec::try_decode_from(bytes)?;
        if sigil != SIGIL {
            return Err(EntryError::MissingSigil.into());
        }
        // decode the version
        let (version, ptr) = Varuint::<u64>::try_decode_from(ptr)?;
        let version = Version::new(version.to_inner());
        if !version.is_supported() {
            return Err(EntryError::InvalidVersion(version.as_u64() as usize).into());
        }
        // decode the vlad
        let (vlad, ptr) = Vlad::try_decode_from(ptr)?;
        // decode the prev link
        let (prev, ptr) = Multihash::try_decode_from(ptr)?;
        // decode the lipmaa link
        let (lipmaa, ptr) = Multihash::try_decode_from(ptr)?;
        // decode the seqno
        let (seqno, ptr) = Varuint::<u64>::try_decode_from(ptr)?;
        let seqno = SeqNo::new(seqno.to_inner());
        // decode the number of ops
        let (num_ops, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
        if *num_ops > crate::limits::MAX_OPS_PER_ENTRY {
            return Err(EntryError::TooManyOps(*num_ops, crate::limits::MAX_OPS_PER_ENTRY).into());
        }
        // decode the ops
        let (ops, ptr) = if *num_ops == 0 {
            (Vec::default(), ptr)
        } else {
            let mut ops = Vec::with_capacity(*num_ops);
            let mut p = ptr;
            for _ in 0..*num_ops {
                let (op, ptr) = Op::try_decode_from(p)?;
                ops.push(op);
                p = ptr;
            }
            (ops, p)
        };
        // decode the number of lock containers
        let (num_locks, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
        if *num_locks > crate::limits::MAX_LOCKS_PER_ENTRY {
            return Err(
                EntryError::TooManyLocks(*num_locks, crate::limits::MAX_LOCKS_PER_ENTRY).into(),
            );
        }
        // decode the lock containers
        let (locks, ptr) = if *num_locks == 0 {
            (Vec::default(), ptr)
        } else {
            let mut locks = Vec::with_capacity(*num_locks);
            let mut p = ptr;
            for _ in 0..*num_locks {
                let (lock, ptr) = Multiproof::try_decode_from(p)?;
                locks.push(lock);
                p = ptr;
            }
            (locks, p)
        };
        // decode the unlock container
        let (unlock, ptr) = Multiproof::try_decode_from(ptr)?;
        // decode the proofs map
        let (num_proofs, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
        if *num_proofs > crate::limits::MAX_PROOFS_PER_ENTRY {
            return Err(EntryError::TooManyProofs(
                *num_proofs,
                crate::limits::MAX_PROOFS_PER_ENTRY,
            )
            .into());
        }
        let (proofs, ptr) = {
            let mut proofs = BTreeMap::new();
            let mut p = ptr;
            for _ in 0..*num_proofs {
                let (name_bytes, ptr) = Varbytes::try_decode_from(p)?;
                let name = String::from_utf8(name_bytes.to_inner())?;
                if name.is_empty() {
                    return Err(EntryError::InvalidProofName.into());
                }
                let (proof_bytes, ptr) = Varbytes::try_decode_from(ptr)?;
                let proof = proof_bytes.to_inner();
                if proof.len() > crate::limits::MAX_PROOF_SIZE {
                    return Err(EntryError::ProofTooLarge(
                        proof.len(),
                        crate::limits::MAX_PROOF_SIZE,
                    )
                    .into());
                }
                proofs.insert(name, proof);
                p = ptr;
            }
            (proofs, p)
        };

        Ok((
            Self {
                version,
                vlad,
                prev,
                lipmaa,
                seqno,
                ops,
                locks,
                unlock,
                proofs,
                cached_address: OnceCell::new(),
            },
            ptr,
        ))
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{:?} - #{}\n\t{}\n\t{}",
            SIGIL,
            self.seqno,
            EncodedMultihash::new(Base::Base32Lower, self.address()),
            EncodedMultihash::new(Base::Base32Lower, self.prev())
        )
    }
}

impl Default for Entry {
    fn default() -> Self {
        Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(SeqNo::FIRST)
            .with_unlock(&Multiproof::null())
            .try_build(|_| Ok(BTreeMap::new()))
            .expect("hardcoded default entry components are valid")
    }
}

impl Entry {
    /// get an iterator over the keys and values
    pub fn iter(&self) -> impl Iterator<Item = (Key, Value)> + '_ {
        ENTRY_FIELDS.iter().filter_map(|k| {
            let key = Key::try_from(*k).ok()?;
            let value = self.get_value(&key)?;
            Some((key, value))
        })
    }

    /// get the Entry's values by Key
    ///
    /// Alongside the fixed entry fields, the view resolves the dynamic
    /// per-position lock paths and per-name proof paths: `/locks/<n>` is
    /// the canonical byte encoding of the lock position `n`, and
    /// `/proofs/<name>` is the bytes of the named proof.
    pub fn get_value(&self, key: &Key) -> Option<Value> {
        match key.as_str() {
            "/entry/" => {
                let mut e = self.clone();
                e.proofs = BTreeMap::new();
                Some(Value::Data(e.into()))
            }
            "/entry/version" => Some(Value::Data(Varuint(self.version.as_u64()).into())),
            "/entry/vlad" => Some(Value::Data(self.vlad.clone().into())),
            "/entry/prev" => Some(Value::Data(Vec::from(&self.prev))),
            "/entry/lipmaa" => Some(Value::Data(Vec::from(&self.lipmaa))),
            "/entry/seqno" => Some(Value::Data(Varuint(self.seqno.as_u64()).into())),
            "/entry/ops" => {
                let mut v = Vec::new();
                v.append(&mut Varuint(self.ops.len()).into());
                self.ops
                    .iter()
                    .for_each(|op| v.append(&mut op.clone().into()));
                Some(Value::Data(v))
            }
            key if key.starts_with("/locks/") => {
                let index = key["/locks/".len()..].parse::<usize>().ok()?;
                self.locks
                    .get(index)
                    .map(|lock| Value::Data(Vec::from(lock.clone())))
            }
            "/entry/unlock" => Some(Value::Data(Vec::from(self.unlock.clone()))),
            key if key.starts_with("/proofs/") => {
                let name = &key["/proofs/".len()..];
                self.proofs.get(name).map(|v| Value::Data(v.clone()))
            }
            _ => None,
        }
    }

    /// Get the multihash link of the previous entry
    pub fn prev(&self) -> Multihash {
        self.prev.clone()
    }

    /// Get the multihash lipmaa link of the entry
    pub fn lipmaa(&self) -> Multihash {
        self.lipmaa.clone()
    }

    /// Get the version of the entry
    pub fn version(&self) -> Version {
        self.version
    }

    /// Get the sequence number of the entry
    pub fn seqno(&self) -> SeqNo {
        self.seqno
    }

    /// Get the vlad for the whole p.log
    pub fn vlad(&self) -> Vlad {
        self.vlad.clone()
    }

    /// get an iterator over the operations in the entry
    pub fn ops(&self) -> impl Iterator<Item = &Op> {
        self.ops.iter()
    }

    /// get an iterator over the lock containers
    pub fn locks(&self) -> impl Iterator<Item = &Multiproof> {
        self.locks.iter()
    }

    /// get the unlock container that proves who authored this entry
    pub fn unlock(&self) -> &Multiproof {
        &self.unlock
    }

    /// get the content address of this entry
    ///
    /// The address is the blake3-256 multihash over the entry's canonical
    /// bytes. The computation runs once per entry and caches through the
    /// thread-safe cell.
    pub fn address(&self) -> Multihash {
        self.cached_address
            .get_or_init(|| {
                let mut entry_bytes = Vec::new();
                self.encode_into_buffer(&mut entry_bytes);
                canonical_address(&entry_bytes)
            })
            .clone()
    }

    /// get the longest common branch context from the ops
    pub fn context(&self) -> Key {
        if self.ops.is_empty() {
            Key::default()
        } else {
            // get the first branch - safe because we checked is_empty() above
            let mut ctx = self
                .ops
                .first()
                .expect("ops vector should not be empty after is_empty() check")
                .clone()
                .path()
                .branch();

            // got through the rest looking for the shortest one
            for k in self.ops.iter() {
                ctx = k.path().branch().longest_common_branch(&ctx);
            }
            ctx
        }
    }

    /// Collect the key paths this entry's operations affect, deduplicated and
    /// in sorted order.
    ///
    /// Every op contributes its path: [`Op::Update`] creates or overwrites the
    /// value stored at the path, [`Op::Delete`] removes it, and [`Op::Noop`]
    /// touches the path so the authorization containers evaluate the policy
    /// that governs it. The acceptance gate of the provenance-log
    /// specification requires one authorization evidence for each affected
    /// key path.
    pub fn affected_paths(&self) -> BTreeSet<Key> {
        self.ops.iter().map(Op::path).collect()
    }

    /// Collect the key paths this entry publishes, deduplicated and in sorted
    /// order.
    ///
    /// Only [`Op::Update`] publishes a key: it stores a value at the path, and
    /// the stored value is the published key. [`Op::Delete`] removes a value
    /// and publishes nothing, and [`Op::Noop`] touches a path without storing
    /// one. The acceptance gate of the provenance-log specification requires
    /// one key-publication evidence for each published key.
    pub fn published_keys(&self) -> BTreeSet<Key> {
        self.ops
            .iter()
            .filter_map(|op| match op {
                Op::Update(path, _) => Some(path.clone()),
                _ => None,
            })
            .collect()
    }
}

/// the canonical content address of canonical entry bytes
///
/// The blake3-256 multihash over the bytes the caller supplies. The entry
/// addresses compute over their canonical encoding the same way, so the
/// alleged-address recompute of the log runtime and this helper share one
/// rule.
///
/// # Examples
///
/// ```
/// use multi_hash::Multihash;
/// use provenance_log::entry::canonical_address;
///
/// let address = canonical_address(b"entry bytes");
/// assert_ne!(address, Multihash::default());
/// ```
#[must_use]
pub fn canonical_address(bytes: &[u8]) -> Multihash {
    let mut hash_builder = mh::Builder::new(Codec::Blake3)
        .expect("Blake3 is a hashing codec, a builder for it should always be created");
    hash_builder.update(bytes);
    // Blake3 is an extendable-output codec in the multihash table and the
    // address policy pins a 32-byte digest, so the output length is set
    // explicitly.
    hash_builder.output_len(32);
    hash_builder
        .try_build()
        .expect("a Blake3 multihash with a 32 byte digest should always build")
}

/// Builder for Entry objects
///
/// The `Builder` pattern ensures all required fields are present before constructing an `Entry`.
/// It also handles the proof generation process, allowing you to sign or otherwise prove the
/// entry's contents.
///
/// # Required Fields
///
/// - **vlad**: The log's VLAD identifier (set via `with_vlad`)
/// - **unlock**: The unlock container (set via `with_unlock`)
/// - **seqno**: Sequence number (optional, defaults to 0)
///
/// # Proof Generation
///
/// The `try_build` method takes a closure that receives a mutable reference to the entry
/// (with all fields except `proof` populated) and must return the entry's named proofs:
///
/// ```rust,no_run
/// # use provenance_log::{entry, SeqNo};
/// # use multi_proof::Multiproof;
/// # use multi_trait::Null as _;
/// # use multi_vlad::Vlad;
/// # use multi_key::Multikey;
/// let vlad = Vlad::default();
/// let signing_key = Multikey::default(); // Your signing key
///
/// let entry = entry::Builder::default()
///     .with_vlad(&vlad)
///     .with_seqno(SeqNo::FIRST)
///     .with_unlock(&Multiproof::null())
///     .try_build(|entry| {
///         // Serialize the entry
///         let entry_bytes: Vec<u8> = entry.clone().into();
///
///         // Sign it and return named proofs
///         // let signature = signing_key.sign(&entry_bytes)?;
///         Ok(std::collections::BTreeMap::new()) // Return named proofs
///     })
///     .unwrap();
/// ```
///
/// # Chaining Entries
///
/// To build a subsequent entry, use `Builder::from(&previous_entry)`:
///
/// ```rust,no_run
/// # use provenance_log::{Entry, entry};
/// # use multi_proof::Multiproof;
/// # use multi_trait::Null as _;
/// # let previous_entry = Entry::default();
/// let next_entry = entry::Builder::from(&previous_entry)
///     .with_unlock(&Multiproof::null())
///     .try_build(|_| Ok(std::collections::BTreeMap::new()))
///     .unwrap();
/// ```
#[derive(Clone)]
pub struct Builder {
    version: Version,
    vlad: Option<Vlad>,
    prev: Option<Multihash>,
    lipmaa: Option<Multihash>,
    seqno: Option<SeqNo>,
    ops: Vec<Op>,
    locks: Vec<Multiproof>,
    unlock: Option<Multiproof>,
}

impl Default for Builder {
    fn default() -> Self {
        Self {
            version: Version::CURRENT,
            vlad: None,
            prev: None,
            lipmaa: None,
            seqno: None,
            ops: Vec::default(),
            locks: Vec::default(),
            unlock: None,
        }
    }
}

// this initializes a builder for the next entry after this one
impl From<&Entry> for Builder {
    fn from(entry: &Entry) -> Self {
        Self {
            version: Version::CURRENT,
            vlad: Some(entry.vlad()),
            prev: Some(entry.address()),
            lipmaa: None,
            seqno: Some(entry.seqno().next()),
            ops: Vec::default(),
            locks: entry.locks.clone(),
            unlock: None,
        }
    }
}

impl Builder {
    /// Set the version
    ///
    /// [`Self::try_build`] rejects unsupported versions; the current version
    /// is the only supported one.
    pub fn with_version(mut self, version: Version) -> Self {
        self.version = version;
        self
    }

    /// Set the Vlad
    pub fn with_vlad(mut self, vlad: &Vlad) -> Self {
        self.vlad = Some(vlad.clone());
        self
    }

    /// Set the previous entry's link
    pub fn with_prev(mut self, prev: &Multihash) -> Self {
        self.prev = Some(prev.clone());
        self
    }

    /// Set the sequence number
    pub fn with_seqno(mut self, seqno: SeqNo) -> Self {
        self.seqno = Some(seqno);
        self
    }

    /// Set the lipmaa link
    pub fn with_lipmaa(mut self, lipmaa: &Multihash) -> Self {
        self.lipmaa = Some(lipmaa.clone());
        self
    }

    /// Set the ops
    pub fn with_ops(mut self, ops: &[Op]) -> Self {
        ops.clone_into(&mut self.ops);
        self
    }

    /// Add an op
    pub fn add_op(mut self, op: &Op) -> Self {
        self.ops.push(op.clone());
        self
    }

    /// Set the lock containers
    pub fn with_locks(mut self, locks: &[Multiproof]) -> Self {
        locks.clone_into(&mut self.locks);
        self
    }

    /// Add a lock container
    pub fn add_lock(mut self, lock: &Multiproof) -> Self {
        self.locks.push(lock.clone());
        self
    }

    /// Set the unlock container
    pub fn with_unlock(mut self, unlock: &Multiproof) -> Self {
        self.unlock = Some(unlock.clone());
        self
    }

    /// Build the Entry from the provided data and then call the `gen_proofs`
    /// closure to generate named proofs (signatures, ZK proofs, etc.)
    pub fn try_build<F>(&self, mut gen_proofs: F) -> Result<Entry, Error>
    where
        F: FnMut(&mut Entry) -> Result<BTreeMap<String, Vec<u8>>, Error>,
    {
        let version = self.version;
        if !version.is_supported() {
            return Err(EntryError::InvalidVersion(version.as_u64() as usize).into());
        }
        let vlad = self.vlad.clone().ok_or(EntryError::MissingVlad)?;
        // the null link of a genesis position is the multihash default
        // encoding, the two-octet identity form
        let prev = self.prev.clone().unwrap_or_default();
        let seqno = self.seqno.unwrap_or(SeqNo::FIRST);
        let lipmaa = if seqno.is_lipmaa() {
            self.lipmaa.clone().ok_or(EntryError::MissingLipmaaLink)?
        } else {
            Multihash::default()
        };
        let unlock = self.unlock.clone().ok_or(EntryError::MissingUnlock)?;

        // first construct an entry with every field except the proofs
        let mut entry = Entry {
            version,
            vlad,
            prev,
            seqno,
            lipmaa,
            ops: self.ops.clone(),
            locks: self.locks.clone(),
            unlock,
            proofs: BTreeMap::new(),
            cached_address: OnceCell::new(),
        };

        // call the gen_proofs closure to create and store the proof data
        entry.proofs = gen_proofs(&mut entry)?;

        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::test_container;

    #[test]
    fn test_builder() {
        let vlad = Vlad::default();
        let op = Op::default();
        let entry = Builder::default()
            .with_vlad(&vlad)
            .with_unlock(&Multiproof::null())
            .add_op(&op)
            .add_op(&op)
            .add_op(&op)
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        assert_eq!(entry.seqno(), SeqNo::FIRST);
        assert!(entry.prev().is_null());
        assert!(entry.lipmaa().is_null());
        for op in entry.ops() {
            assert_eq!(Op::default(), op.clone());
        }
        assert_eq!(format!("{}", entry.context()), "/".to_string());
    }

    #[test]
    fn test_builder_next() {
        let vlad = Vlad::default();
        let op = Op::default();
        let entry = Builder::default()
            .with_vlad(&vlad)
            .with_unlock(&Multiproof::null())
            .add_op(&op)
            .add_op(&op)
            .add_op(&op)
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        assert_eq!(entry.seqno(), SeqNo::FIRST);
        for op in entry.ops() {
            assert_eq!(Op::default(), op.clone());
        }
        assert_eq!(format!("{}", entry.context()), "/".to_string());

        let entry2 = Builder::from(&entry)
            .with_unlock(&Multiproof::null())
            .add_op(&op)
            .add_op(&op)
            .add_op(&op)
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        assert_eq!(entry2.seqno(), SeqNo::new(1));
        assert_eq!(entry2.prev(), entry.address());
        assert!(entry2.lipmaa().is_null());
        for op in entry2.ops() {
            assert_eq!(Op::default(), op.clone());
        }
    }

    #[test]
    fn test_entry_iter() {
        let vlad = Vlad::default();
        let op = Op::default();
        let entry = Builder::default()
            .with_vlad(&vlad)
            .with_unlock(&Multiproof::null())
            .add_op(&op)
            .add_op(&op)
            .add_op(&op)
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        assert_eq!(entry.seqno(), SeqNo::FIRST);
        for (key, _value) in entry.iter() {
            assert!(ENTRY_FIELDS.contains(&key.as_str()));
        }
    }

    #[test]
    fn test_round_trip() {
        let vlad = Vlad::default();
        let lock = test_container("lock one");
        let op = Op::Update("/move".try_into().unwrap(), Value::Str("zig!".into()));
        let entry = Builder::default()
            .with_vlad(&vlad)
            .add_lock(&lock)
            .with_unlock(&Multiproof::null())
            .add_op(&op)
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        let bytes: Vec<u8> = entry.clone().into();
        let decoded = Entry::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded, entry);
        assert_eq!(decoded.address(), entry.address());
    }

    #[test]
    fn test_address_matches_recompute() {
        let vlad = Vlad::default();
        let entry = Builder::default()
            .with_vlad(&vlad)
            .with_unlock(&Multiproof::null())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        let bytes: Vec<u8> = entry.clone().into();
        assert_eq!(entry.address(), canonical_address(&bytes));
        // the same content carries one address
        assert_eq!(entry.address(), entry.clone().address());
    }

    #[test]
    fn test_null_link_rule() {
        // the null link is the two-octet identity form of the multihash
        let encoded = Vec::from(&Multihash::default());
        assert_eq!(encoded, vec![0x00, 0x00]);
        let decoded = Multihash::try_from(encoded.as_slice()).unwrap();
        assert!(decoded.is_null());
    }

    #[test]
    fn test_affected_paths() {
        let vlad = Vlad::default();
        let entry = Builder::default()
            .with_vlad(&vlad)
            .with_unlock(&Multiproof::null())
            .add_op(&Op::Noop(Key::try_from("/forks/").unwrap()))
            .add_op(&Op::Update(
                Key::try_from("/foo/bar").unwrap(),
                Value::default(),
            ))
            // a repeated path must appear only once
            .add_op(&Op::Update(
                Key::try_from("/foo/bar").unwrap(),
                Value::Str("again".into()),
            ))
            .add_op(&Op::Delete(Key::try_from("/baz").unwrap()))
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        let affected: Vec<String> = entry
            .affected_paths()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(affected, vec!["/baz", "/foo/bar", "/forks/"]);
    }

    #[test]
    fn test_published_keys() {
        let vlad = Vlad::default();
        let entry = Builder::default()
            .with_vlad(&vlad)
            .with_unlock(&Multiproof::null())
            .add_op(&Op::Noop(Key::try_from("/forks/").unwrap()))
            .add_op(&Op::Update(
                Key::try_from("/foo/bar").unwrap(),
                Value::default(),
            ))
            // a repeated path must appear only once
            .add_op(&Op::Update(
                Key::try_from("/foo/bar").unwrap(),
                Value::Str("again".into()),
            ))
            .add_op(&Op::Delete(Key::try_from("/baz").unwrap()))
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        let published: Vec<String> = entry
            .published_keys()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(published, vec!["/foo/bar"]);
    }

    #[test]
    fn test_no_ops_affect_nothing() {
        let entry = Entry::default();
        assert!(entry.affected_paths().is_empty());
        assert!(entry.published_keys().is_empty());
    }
}

/*
in wild's embrace, hearts find their rest,
nature's gifts, for the loving, are best.
in every leaf, in each bird's song,
the wilderness, where souls belong.
*/
