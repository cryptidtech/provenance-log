// SPDX-License-Identifier: Apache-2.0

//! The multiformats form of [`Entry`]
//!
//! One multiformats entry
//! is the varuint of the
//! [the provenance-log-entry codec](multi_codec::Codec::ProvenanceLogEntry)
//! code, then the version, the VLAD, the previous link CID, the
//! lipmaa link CID, the sequence number, the operations, the lock
//! bindings, and the proofs, one varuint count at a time. The framing
//! code of this module is the wire the known-answer vectors pin, and it
//! moves here out of the core type file untouched.

use crate::entry::Entry;
use crate::error::{EntryError, Error};
use crate::limits::{MAX_LOCKS_PER_ENTRY, MAX_OPS_PER_ENTRY};
use crate::lock::ProofName;
use crate::op::Op;
use crate::types::{SeqNo, Version};
use crate::{key::Key, lock::LockBinding};
use multi_cid::Cid;
use multi_codec::Codec;
use multi_trait::{EncodeIntoBuffer, Null as _, TryDecodeFrom};
use multi_util::Varbytes;
use multi_vlad::Vlad;
use std::collections::BTreeMap;
use unsigned_varint::decode::Error as VarintError;

/// the canonical naming of the varuint rejection of one entry-frame read
///
/// The frame reads its fields and its counts through the checked
/// varuint form, whose non-minimal form carries the bytes the canonical
/// encoding would not write: the read names the canonical rejection of
/// the entry instead of the generic wrap error, so the over-long count
/// form rejects at the entry frame.
///
/// # Errors
///
/// Reports [`EntryError::NonCanonicalEncoding`] for the non-minimal
/// form of a varuint read, and the wrap error of every other read
/// failure.
fn canonical_varint(error: multi_trait::Error) -> Error {
    match error {
        #[cfg(feature = "std")]
        multi_trait::Error::UnsignedVarintDecode {
            source: VarintError::NotMinimal,
        } => EntryError::NonCanonicalEncoding.into(),
        #[cfg(not(feature = "std"))]
        multi_trait::Error::UnsignedVarintDecode { ref message }
            if message.contains("not minimal") =>
        {
            EntryError::NonCanonicalEncoding.into()
        }
        other => other.into(),
    }
}

/// the complete canonical wire of the entry: the body fields, and then
/// the proofs, in ascending name order
pub fn encode(entry: &Entry) -> Vec<u8> {
    let mut out = Vec::new();
    encode_body_into(entry, &mut out);
    // add in the number of proofs
    crate::entry::wire_count(entry.proofs().count()).encode_into_buffer(&mut out);
    // add in the proofs, in ascending name order
    for (name, proof_bytes) in entry.proofs() {
        crate::entry::wire_count(name.as_str().len()).encode_into_buffer(&mut out);
        out.extend_from_slice(name.as_str().as_bytes());
        crate::entry::wire_count(proof_bytes.len()).encode_into_buffer(&mut out);
        out.extend_from_slice(proof_bytes);
    }
    out
}

/// the canonical wire with one proof dropped from the proofs map
pub fn encode_without_proof(entry: &Entry, exclude: Option<&ProofName>) -> Vec<u8> {
    let mut out = Vec::new();
    let proofs: Vec<(&ProofName, &[u8])> = entry
        .proofs()
        .filter(|(name, _)| Some(*name) != exclude)
        .collect();
    encode_body_into(entry, &mut out);
    crate::entry::wire_count(proofs.len()).encode_into_buffer(&mut out);
    for (name, proof_bytes) in proofs {
        crate::entry::wire_count(name.as_str().len()).encode_into_buffer(&mut out);
        out.extend_from_slice(name.as_str().as_bytes());
        crate::entry::wire_count(proof_bytes.len()).encode_into_buffer(&mut out);
        out.extend_from_slice(proof_bytes);
    }
    out
}

/// the body fields into one buffer
pub fn encode_body_into(entry: &Entry, out: &mut Vec<u8>) {
    // add in the entry sigil
    u64::from(crate::entry::SIGIL).encode_into_buffer(out);
    // add in the version
    entry.version.as_u64().encode_into_buffer(out);
    // add in the vlad slot: the genesis entry carries the VLAD wire
    // and every entry above it carries the CID, under the entry's slot
    // form
    out.extend_from_slice(&entry.vlad_bytes());
    // add in the prev link, the canonical CID encoding
    entry.prev.encode_into_buffer(out);
    // add in the lipmaa link, the canonical CID encoding
    entry.lipmaa.encode_into_buffer(out);
    // add in the seqno
    entry.seqno.as_u64().encode_into_buffer(out);
    // add in the number of ops and the ops, in entry order
    crate::entry::wire_count(entry.ops.len()).encode_into_buffer(out);
    entry.ops.iter().for_each(|op| op.encode_into_buffer(out));
    // add in the number of bindings and the bindings, in ascending
    // path order
    crate::entry::wire_count(entry.locks.len()).encode_into_buffer(out);
    entry
        .locks
        .iter()
        .for_each(|binding| super::lock_binding::encode_into_buffer(binding, out));
}

/// the decoded entry of one canonical multiformats entry wire, and the
/// bytes after it
///
/// # Errors
///
/// Reports the entry framing, the cap, and the canonical-order
/// rejections of the wire.
pub fn parse(bytes: &[u8]) -> Result<(Entry, &[u8]), Error> {
    // decode the sigil
    let (sigil, ptr) = Codec::try_decode_from(bytes).map_err(|error| match error {
        multi_codec::Error::Multitrait(why) => canonical_varint(why),
        other => other.into(),
    })?;
    if sigil != crate::entry::SIGIL {
        return Err(EntryError::MissingSigil.into());
    }
    // decode the version: the wire of an earlier version carries a
    // different lock section, so every version outside the current
    // one rejects closed
    let (version_raw, ptr) = u64::try_decode_from(ptr).map_err(canonical_varint)?;
    let version = Version::new(version_raw);
    if !version.is_supported() {
        return Err(EntryError::InvalidVersion(version_raw as usize).into());
    }
    // decode the vlad slot: the genesis entry carries the VLAD wire,
    // whose sigil lead opens the slot, and every entry above it carries
    // the CID of the VLAD, whose version-one lead opens the slot, so
    // the two forms are disjoint and the slot branches on the lead: a
    // vlad-led slot decodes the vlad, whose rejection carries back, and
    // every other lead decodes the CID, whose rejection carries back
    let (vlad, ptr) = if Codec::try_decode_from(ptr).is_ok_and(|(lead, _)| lead == Codec::Vlad) {
        let (vlad, ptr) = Vlad::try_decode_from(ptr)?;
        (crate::entry::EntryVlad::Full(vlad), ptr)
    } else {
        let (cid, ptr) = Cid::try_decode_from(ptr)?;
        (crate::entry::EntryVlad::Cid(cid), ptr)
    };
    // decode the links and validate their form
    let (prev, ptr) = Cid::try_decode_from(ptr)?;
    crate::entry::check_link(&prev)?;
    let (lipmaa, ptr) = Cid::try_decode_from(ptr)?;
    crate::entry::check_link(&lipmaa)?;
    // decode the seqno
    let (seqno, ptr) = u64::try_decode_from(ptr).map_err(canonical_varint)?;
    let seqno = SeqNo::new(seqno);
    // decode the number of ops and the ops
    let (num_ops, rest) = u64::try_decode_from(ptr).map_err(canonical_varint)?;
    let num_ops = crate::entry::wire_len(num_ops, MAX_OPS_PER_ENTRY)
        .map_err(|count| EntryError::TooManyOps(count, MAX_OPS_PER_ENTRY))?;
    let mut ptr = rest;
    let mut ops = Vec::new();
    for _ in 0..num_ops {
        let (op, rest) = Op::try_decode_from(ptr)?;
        ops.push(op);
        ptr = rest;
    }
    // the typed ingest: the keys rule of the staged operations holds
    // the op values to the key store rules at the decode, where the
    // entry carries the operations alone
    crate::serde::check_keys_ingest(&ops)?;
    // decode the number of lock bindings and the bindings, in
    // ascending path order
    let (num_locks, rest) = u64::try_decode_from(ptr).map_err(canonical_varint)?;
    let num_locks = crate::entry::wire_len(num_locks, MAX_LOCKS_PER_ENTRY)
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
        let (container, rest) = crate::entry::container_of_frame(rest)?;
        let binding = LockBinding::new(path, container)?;
        locks.push(binding);
        ptr = rest;
    }
    // decode the number of proofs and the proofs, in ascending name
    // order
    let (num_proofs, rest) = u64::try_decode_from(ptr).map_err(canonical_varint)?;
    let num_proofs = crate::entry::wire_len(num_proofs, crate::limits::MAX_PROOFS_PER_ENTRY)
        .map_err(|count| EntryError::TooManyProofs(count, crate::limits::MAX_PROOFS_PER_ENTRY))?;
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
        if proof_bytes.len() > crate::limits::MAX_PROOF_SIZE {
            return Err(EntryError::ProofTooLarge(
                proof_bytes.len(),
                crate::limits::MAX_PROOF_SIZE,
            )
            .into());
        }
        proofs.insert(name, proof_bytes);
        ptr = rest;
    }
    // the typed ingest: the proof that a signature check consumes is a
    // multisig. The genesis entry runs the entry proof through the
    // signature check of its genesis lock, so the value at the entry
    // name decodes as a multisig. Every other entry keeps the proof
    // form the op that reads it consumes: a raw preimage proof and a
    // sealed decapsulation proof stay untyped,
    // because the ops that read them consume those forms, and a
    // non-genesis entry proof rejects at the replay's signature check.
    if seqno == SeqNo::FIRST
        && prev.is_null()
        && let Some(entry_proof) = proofs.get(&ProofName::entry())
        && crate::serde::decode_proof_multisig(entry_proof).is_err()
    {
        return Err(EntryError::ProofNotMultisig {
            name: crate::entry::ENTRY_PROOF_NAME.to_owned(),
        }
        .into());
    }
    // digest the complete consumed span into the entry address, so
    // the staged entry seals to the address of its own wire
    let mut entry = Entry::staged(version, vlad, prev, lipmaa, seqno, ops, locks)?;
    for (name, proof_bytes) in proofs {
        entry.insert_proof(name, proof_bytes);
    }
    let entry = entry.seal()?;
    // the decoded entry holds the wire to its canonical form: the
    // span the parse consumed re-encodes to exactly its bytes, so the
    // forms of one entry the counts and the fields carry outside the
    // canonical rule reject with the canonical rejection
    let consumed = bytes.len() - ptr.len();
    if entry.encode_canonical().as_slice() != &bytes[..consumed] {
        return Err(EntryError::NonCanonicalEncoding.into());
    }
    Ok((entry, ptr))
}

#[cfg(test)]
mod tests {
    use super::parse;
    use crate::entry::SIGIL;
    use crate::error::{EntryError, Error};
    use crate::lock::ProofName;
    use crate::types::Version;
    use multi_cid::Cid;
    use multi_codec::Codec;
    use multi_trait::{EncodeInto as _, EncodeIntoBuffer as _, Null as _};
    use multi_vlad::Vlad;

    /// a hand-built wire of one version, with the null VLAD slot, the
    /// null links, the sequence number, and the empty sections
    fn wire_of(version: u64, seqno: u64) -> Vec<u8> {
        let mut out = Vec::new();
        u64::from(SIGIL).encode_into_buffer(&mut out);
        version.encode_into_buffer(&mut out);
        out.extend_from_slice(&Vec::from(&Vlad::null()));
        let null: Vec<u8> = Cid::null().encode_into();
        out.extend_from_slice(&null);
        out.extend_from_slice(&null);
        seqno.encode_into_buffer(&mut out);
        0u64.encode_into_buffer(&mut out);
        0u64.encode_into_buffer(&mut out);
        0u64.encode_into_buffer(&mut out);
        out
    }

    /// the version 8 wire of the 10 model rejects at the decode
    ///
    /// The 11 wire raises the entry version to 9, and the version rule
    /// the decode already carries rejects every version outside the
    /// current one, so the 8 wire rejects closed.
    #[test]
    fn test_the_version_8_wire_rejects() {
        let wire = wire_of(8, 0);
        let why = parse(&wire).expect_err("the version 8 wire rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::InvalidVersion(8))),
            "the version 8 wire rejects at the version rule: {why:?}",
        );
    }

    /// the test VLAD of the slot forms, one key-carrying VLAD over the
    /// suite the build defaults to
    fn test_vlad() -> Vlad {
        use crate::proof::{Family, Purpose};
        use multi_proof::PublicValue;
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
            let message =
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
                .expect("the test container compiles");
            multi_vlad::Builder::default()
                .with_signing_key(&key)
                .with_message(&crate::wire::vlad_message_bytes(&message))
                .try_build_advance()
                .expect("the vlad signs")
                .0
                .vlad
        })
        .clone()
    }

    /// the multisig frame the genesis typed ingest reads, one decodable
    /// multisig over fixed bytes
    fn null_multisig_frame() -> Vec<u8> {
        let fixed = multi_sig::Builder::new(Codec::EddsaMsig)
            .with_message_bytes(b"null provider")
            .with_signature_bytes(&[0xaa, 0xbb])
            .try_build()
            .expect("the fixed multisig frame builds");
        Vec::from(&fixed)
    }

    /// the framed wire of the forged entry the test writes at the byte
    /// level: the slot the test carries, the null links, the sequence
    /// number, the empty ops and bindings, and the entry proof whose
    /// multisig the genesis typed ingest reads
    fn forged_wire(slot: &[u8], seqno: u64) -> Vec<u8> {
        let mut out = Vec::new();
        u64::from(SIGIL).encode_into_buffer(&mut out);
        Version::CURRENT.as_u64().encode_into_buffer(&mut out);
        out.extend_from_slice(slot);
        let null: Vec<u8> = Cid::null().encode_into();
        out.extend_from_slice(&null);
        out.extend_from_slice(&null);
        seqno.encode_into_buffer(&mut out);
        0u64.encode_into_buffer(&mut out);
        0u64.encode_into_buffer(&mut out);
        // the one proof, whose name and frame the counts the wire names
        1u64.encode_into_buffer(&mut out);
        let name = ProofName::entry();
        let name = name.as_str();
        crate::entry::wire_count(name.len()).encode_into_buffer(&mut out);
        out.extend_from_slice(name.as_bytes());
        let proof = null_multisig_frame();
        crate::entry::wire_count(proof.len()).encode_into_buffer(&mut out);
        out.extend_from_slice(&proof);
        out
    }

    /// the genesis wire whose slot carries the CID rejects at the
    /// sequence-number rule of the slot form
    ///
    /// The slot form keys to the sequence number: the genesis entry
    /// carries the full VLAD, and every entry above it carries the CID
    /// of the VLAD. A genesis wire whose slot holds the CID rejects at
    /// the decode.
    #[test]
    fn test_the_genesis_wire_rejects_the_cid_slot() {
        let cid = crate::entry::log_vlad_cid(&test_vlad()).expect("the rule CID mints");
        let wire = forged_wire(&cid.encode_into(), 0);
        let why = parse(&wire).expect_err("the genesis wire with the CID slot rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::GenesisCarriesVladCid)),
            "the genesis wire rejects the CID slot: {why:?}",
        );
    }

    /// the later wire whose slot carries the full VLAD rejects at the
    /// sequence-number rule of the slot form
    #[test]
    fn test_the_later_wire_rejects_the_full_vlad_slot() {
        let wire = forged_wire(&test_vlad().encode_into(), 1);
        let why = parse(&wire).expect_err("the later wire with the full VLAD slot rejects");
        assert!(
            matches!(why, Error::Entry(EntryError::LaterEntryCarriesVlad)),
            "the later wire rejects the full VLAD slot: {why:?}",
        );
    }
}
