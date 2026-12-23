// SPDX-License-Identifier: Apache-2.0

//! The circuit material of the MPC-in-the-head check
//!
//! The multi-mpcith engine proves Boolean circuits. The provider check
//! names one ordered circuit-steps capture and the parameter set the run
//! consumes, and the proof commits to one public key the engine
//! verifies over. The check reconstructs the circuit view the engine
//! installs and verifies against.
//!
//! The descriptor carries the engine's wire contract verbatim: the input
//! wires occupy `0..num_inputs`, and gate `j` appends the output wire
//! `num_inputs + j`, so the gate slice is a topologically ordered DAG.
//! The engine validates the shape of a circuit when a run installs it.
//! the descriptor captures the steps it names.
//!
//! ## Wire form
//!
//! ```text
//! material = Varuint(1)                    // framing version, only 1 defined
//!          | Varuint(params.parties)
//!          | Varuint(params.instances)
//!          | Varuint(params.checked)
//!          | Varuint(num_inputs)
//!          | Varuint(gate count)
//!          | gate*                         // in order
//!          | Varuint(output wire count)
//!          | Varuint(output wire)*
//! gate    = Varuint(tag) | Varuint(arg)*
//! ```
//!
//! Gate tags: 0 `Xor{a,b}`, 1 `And{a,b}`, 2 `Not{a}`, 3 `Const(c as
//! 0/1)`, 4 `XorConst{a, c as 0/1}`. Wire indices and the constant bit
//! carry as plain varuints.
//!
//! ## Digest rule
//!
//! The digest over the canonical material is SHA2-256 under the `fips`
//! feature and blake3 otherwise. Both are 32 octets.
//! [`CircuitSteps::decode`] accepts only input octets that are the
//! canonical form of the content they parse to: the decode recomputes
//! the digest over the canonical re-encoding of the parsed content and
//! compares it with the digest over the input octets, so a truncated,
//! padded, or otherwise non-canonical framing fails closed at decode.
//!
//! ## Binding inputs
//!
//! The engine treats its Fiat-Shamir seed and its committed-relation
//! digest as opaque caller values, so the check pins the pair: the seed
//! is the 32-octet seed the container names, and the committed-relation
//! digest is the same digest-codec rule over exactly the committed octets
//! the proof commits to. A proof verifies only when its creator built its
//! own engine over the identical pair.

use multi_key::{AttrId, Multikey};
use multi_mpcith::{
    Circuit, Gate, Kkw18, KkwParams, MlKemCircuit, MlKemSuite, SEED_BYTES, evaluate_keygen,
};
use multi_proof::provider::MpcithInputs;
use multi_trait::TryDecodeFrom;
use multi_util::{CodecInfo, Varuint};
use zeroize::Zeroizing;

use super::{Check, ProviderError};

/// the framing version of the material wire form
///
/// The version field carries 1. No other value is defined, and a material
/// carrying another value rejects at decode.
const FRAMING_VERSION: u64 = 1;

/// the local decode cap on the gate count of one descriptor
///
/// The engine's own gate cap is `multi_mpcith::CAP_GATES` (`1 << 20`), and
/// the engine install stays the authoritative shape check. The decode cap
/// sits above it on purpose: the wire form stays stable across engine
/// point releases, while the cap still bounds the work a crafted gate
/// count can force at decode.
const CAP_GATES: u64 = 2u64 << 20;

/// the octet length of the circuit-steps digest: 64 octets in the `pqc`
/// build, whose digest forms carry 64 octets, and 32 octets otherwise
#[cfg(feature = "pqc")]
const DIGEST_LEN: usize = 64;
#[cfg(not(feature = "pqc"))]
const DIGEST_LEN: usize = 32;

/// the digest codec of the material: SHA2-512 under the `pqc` and `fips`
/// feature set, SHA2-256 under the `fips` feature alone, and blake3
/// otherwise, at [`DIGEST_LEN`] octets
#[cfg(all(feature = "pqc", feature = "fips"))]
const DIGEST_CODEC: multi_codec::Codec = multi_codec::Codec::Sha2512;
#[cfg(all(feature = "pqc", not(feature = "fips")))]
const DIGEST_CODEC: multi_codec::Codec = multi_codec::Codec::Blake3;
#[cfg(all(not(feature = "pqc"), feature = "fips"))]
const DIGEST_CODEC: multi_codec::Codec = multi_codec::Codec::Sha2256;
#[cfg(not(any(feature = "pqc", feature = "fips")))]
const DIGEST_CODEC: multi_codec::Codec = multi_codec::Codec::Blake3;

/// the typed circuit-steps descriptor of the provider check
///
/// The descriptor carries the parsed content the engine reinstall
/// needs: the parameter set, the input wire count, the ordered gate
/// list, and the output wire indices. [`CircuitSteps::decode`] parses
/// the canonical material form, so the accessors serve without a fresh
/// parse.
#[derive(Debug)]
struct CircuitSteps {
    /// the captured parameter set
    params: KkwParams,
    /// the captured input wire count
    inputs: u32,
    /// the captured gate list
    gates: Vec<Gate>,
    /// the captured output wire indices
    outputs: Vec<u32>,
}

impl CircuitSteps {
    /// parse the canonical material form into a descriptor
    ///
    /// The parse rejects an empty input, a truncated or malformed varuint,
    /// an unknown framing version, a parameter outside its field range, an
    /// input count outside the u32 range, a gate count above the engine
    /// gate cap, an unknown gate tag, an output wire outside the wire
    /// space, trailing bytes, and a gate list without an AND gate. The
    /// constant bit of a Const and XorConst gate carries as 0 or 1.
    ///
    /// The decode is fail closed in one step: the varuint parse accepts
    /// only the minimal form, and the digest rule recomputes the digest
    /// over the canonical re-encoding of the parsed content and rejects
    /// when the input octets do not carry exactly that form — a constant
    /// argument above 1 names the same content non-canonically and rejects
    /// here. The descriptor returns the parsed content, and nothing of
    /// the input octets rides beside it.
    ///
    /// # Errors
    ///
    /// Reports [`ProviderError::Mpcith`] for every rule above and for a
    /// digest mismatch.
    fn decode(bytes: &[u8]) -> Result<Self, ProviderError> {
        let StepsParts {
            params,
            inputs,
            gates,
            outputs,
        } = parse_steps(bytes)?;
        let material = build_material(params, inputs, &gates, &outputs)?;
        if material_digest(bytes)? != material_digest(&material)? {
            return Err(ProviderError::Mpcith(
                "the circuit steps digest does not match its material".to_string(),
            ));
        }
        Ok(Self {
            params,
            inputs,
            gates,
            outputs,
        })
    }

    /// the captured parameter set
    fn params(&self) -> KkwParams {
        self.params
    }

    /// the circuit view the engine installs and verifies over
    fn circuit(&self) -> Box<dyn Circuit> {
        Box::new(StepsCircuit {
            inputs: self.inputs,
            gates: self.gates.clone(),
            outputs: self.outputs.clone(),
        })
    }
}

/// the circuit view of one captured descriptor
///
/// The view carries the captured wire counts and the decoded gate list.
/// `clone_box` clones the view, as the engine's boxed-circuit contract
/// requires. The engine validates the shape of the view at install time.
#[derive(Debug, Clone)]
struct StepsCircuit {
    inputs: u32,
    gates: Vec<Gate>,
    outputs: Vec<u32>,
}

impl Circuit for StepsCircuit {
    fn num_inputs(&self) -> u32 {
        self.inputs
    }

    fn gates(&self) -> &[Gate] {
        &self.gates
    }

    fn output_wires(&self) -> &[u32] {
        &self.outputs
    }

    fn clone_box(&self) -> Box<dyn Circuit> {
        Box::new(self.clone())
    }
}

/// the parsed content of one material form
struct StepsParts {
    params: KkwParams,
    inputs: u32,
    gates: Vec<Gate>,
    outputs: Vec<u32>,
}

/// parse one material form into its captured content
///
/// The rules of the parse follow the wire form: the framing version, the
/// three parameter fields, the input and gate counts, the ordered gate
/// list, and the output wire list. The parse stays free of engine calls —
/// the shape contract is the engine install's, and the parse enforces the
/// descriptor-surface rules the family layer owns.
///
/// # Errors
///
/// Reports [`ProviderError::Mpcith`] for every parse rule of
/// [`CircuitSteps::decode`] except the digest rule.
fn parse_steps(bytes: &[u8]) -> Result<StepsParts, ProviderError> {
    if bytes.is_empty() {
        return Err(ProviderError::Mpcith(
            "the circuit steps material is empty".to_string(),
        ));
    }
    let (version, rest) = decode_varu64(bytes)?;
    if version != FRAMING_VERSION {
        return Err(ProviderError::Mpcith(
            "the circuit steps material carries an unknown framing version".to_string(),
        ));
    }
    let (parties, rest) = decode_varu64(rest)?;
    let (instances, rest) = decode_varu64(rest)?;
    let (checked, rest) = decode_varu64(rest)?;
    let params = params_from_wire(parties, instances, checked)?;
    let (inputs_raw, rest) = decode_varu64(rest)?;
    let inputs = u32::try_from(inputs_raw).map_err(|_| {
        ProviderError::Mpcith(
            "the circuit steps material carries an input count outside the u32 range".to_string(),
        )
    })?;
    let (gate_count, rest) = decode_varu64(rest)?;
    if gate_count > CAP_GATES {
        return Err(ProviderError::Mpcith(
            "the circuit steps material carries a gate count above the engine gate cap".to_string(),
        ));
    }
    // a successful gate parse consumes at least two octets, so the loop
    // ends on the first truncated gate and never allocates past the input
    let mut gates = Vec::new();
    let mut cursor = rest;
    for _ in 0..gate_count {
        let (tag, next) = decode_varu64(cursor)?;
        let (gate, next) = decode_gate(tag, next)?;
        gates.push(gate);
        cursor = next;
    }
    let (output_count, rest) = decode_varu64(cursor)?;
    // the counts fit u64 and stay inside the caps, so the wire-space total
    // cannot overflow
    let wire_total = u64::from(inputs) + gate_count;
    let mut outputs = Vec::new();
    cursor = rest;
    for _ in 0..output_count {
        let (wire, next) = decode_varu64(cursor)?;
        let wire = match u32::try_from(wire) {
            Ok(value) if u64::from(value) < wire_total => value,
            _ => {
                return Err(ProviderError::Mpcith(
                    "the circuit steps carry an output wire outside the wire space".to_string(),
                ));
            }
        };
        outputs.push(wire);
        cursor = next;
    }
    if !cursor.is_empty() {
        return Err(ProviderError::Mpcith(
            "the circuit steps material carries trailing bytes".to_string(),
        ));
    }
    if !gates.iter().any(|gate| matches!(gate, Gate::And { .. })) {
        return Err(ProviderError::Mpcith(
            "the circuit steps carry no and gate".to_string(),
        ));
    }
    Ok(StepsParts {
        params,
        inputs,
        gates,
        outputs,
    })
}

/// decode one gate tag and its arguments
///
/// # Errors
///
/// Reports [`ProviderError::Mpcith`] for an unknown gate tag, for a
/// truncated argument list, and for a wire argument outside the u32
/// range.
fn decode_gate(tag: u64, args: &[u8]) -> Result<(Gate, &[u8]), ProviderError> {
    match tag {
        0 => {
            let (a, args) = decode_wire_arg(args)?;
            let (b, args) = decode_wire_arg(args)?;
            Ok((Gate::Xor { a, b }, args))
        }
        1 => {
            let (a, args) = decode_wire_arg(args)?;
            let (b, args) = decode_wire_arg(args)?;
            Ok((Gate::And { a, b }, args))
        }
        2 => {
            let (a, args) = decode_wire_arg(args)?;
            Ok((Gate::Not { a }, args))
        }
        3 => {
            let (c, args) = decode_bit_arg(args)?;
            Ok((Gate::Const(c), args))
        }
        4 => {
            let (a, args) = decode_wire_arg(args)?;
            let (c, args) = decode_bit_arg(args)?;
            Ok((Gate::XorConst { a, c }, args))
        }
        _ => Err(ProviderError::Mpcith(
            "the circuit steps carry an unknown gate tag".to_string(),
        )),
    }
}

/// decode one wire argument of the gate wire form
///
/// # Errors
///
/// Reports [`ProviderError::Mpcith`] when the input ends inside the
/// argument or the argument does not fit the u32 range.
fn decode_wire_arg(args: &[u8]) -> Result<(u32, &[u8]), ProviderError> {
    let (raw, rest) = decode_varu64(args)?;
    let wire = u32::try_from(raw).map_err(|_| {
        ProviderError::Mpcith(
            "the circuit steps carry a gate argument outside the u32 range".to_string(),
        )
    })?;
    Ok((wire, rest))
}

/// decode one constant-bit argument of the gate wire form
///
/// The canonical bit carries as 0 or 1. A larger value names the same
/// gate non-canonically and rejects through the digest rule of
/// `CircuitSteps::decode`.
///
/// # Errors
///
/// Reports [`ProviderError::Mpcith`] when the input ends inside the
/// argument.
fn decode_bit_arg(args: &[u8]) -> Result<(bool, &[u8]), ProviderError> {
    let (raw, rest) = decode_varu64(args)?;
    Ok((raw != 0, rest))
}

/// reassemble the parameter set from its wire values
///
/// # Errors
///
/// Reports [`ProviderError::Mpcith`] when a parameter field value does
/// not fit its field range.
fn params_from_wire(
    parties: u64,
    instances: u64,
    checked: u64,
) -> Result<KkwParams, ProviderError> {
    let detail = || {
        ProviderError::Mpcith(
            "the circuit steps material carries a parameter outside its field range".to_string(),
        )
    };
    let params = KkwParams::new(
        u8::try_from(parties).map_err(|_| detail())?,
        u16::try_from(instances).map_err(|_| detail())?,
        u16::try_from(checked).map_err(|_| detail())?,
    );
    Ok(params)
}

/// append one varuint field of the material wire form
fn push_varuint(material: &mut Vec<u8>, value: u64) {
    material.extend_from_slice(&Vec::from(Varuint(value)));
}

/// build the canonical material over a captured content
///
/// # Errors
///
/// Reports [`ProviderError::Mpcith`] when the gate set carries a gate the
/// descriptor does not encode.
fn build_material(
    params: KkwParams,
    inputs: u32,
    gates: &[Gate],
    outputs: &[u32],
) -> Result<Vec<u8>, ProviderError> {
    let mut material = Vec::new();
    push_varuint(&mut material, FRAMING_VERSION);
    push_varuint(&mut material, u64::from(params.parties));
    push_varuint(&mut material, u64::from(params.instances));
    push_varuint(&mut material, u64::from(params.checked));
    push_varuint(&mut material, u64::from(inputs));
    push_varuint(&mut material, gates.len() as u64);
    for gate in gates {
        match *gate {
            Gate::Xor { a, b } => {
                push_varuint(&mut material, 0);
                push_varuint(&mut material, u64::from(a));
                push_varuint(&mut material, u64::from(b));
            }
            Gate::And { a, b } => {
                push_varuint(&mut material, 1);
                push_varuint(&mut material, u64::from(a));
                push_varuint(&mut material, u64::from(b));
            }
            Gate::Not { a } => {
                push_varuint(&mut material, 2);
                push_varuint(&mut material, u64::from(a));
            }
            Gate::Const(c) => {
                push_varuint(&mut material, 3);
                push_varuint(&mut material, u64::from(c));
            }
            Gate::XorConst { a, c } => {
                push_varuint(&mut material, 4);
                push_varuint(&mut material, u64::from(a));
                push_varuint(&mut material, u64::from(c));
            }
            // the engine gate set is non-exhaustive: a future variant has
            // no canonical tag yet and cannot ride the material
            _ => {
                return Err(ProviderError::Mpcith(
                    "the circuit steps carry a gate the descriptor does not encode".to_string(),
                ));
            }
        }
    }
    push_varuint(&mut material, outputs.len() as u64);
    for wire in outputs {
        push_varuint(&mut material, u64::from(*wire));
    }
    Ok(material)
}

/// decode one varuint field of the material wire form
///
/// # Errors
///
/// Reports [`ProviderError::Mpcith`] when the input ends inside the field
/// or the field does not carry the minimal form.
fn decode_varu64(bytes: &[u8]) -> Result<(u64, &[u8]), ProviderError> {
    let (value, rest) = Varuint::<u64>::try_decode_from(bytes).map_err(|_| {
        ProviderError::Mpcith(
            "the circuit steps material carries a truncated or malformed varuint".to_string(),
        )
    })?;
    Ok((value.to_inner(), rest))
}

/// digest octets under the descriptor's digest codec
///
/// The digest follows the frame rule the module carries: [`DIGEST_CODEC`]
/// over [`DIGEST_LEN`] octets — 64 octets in the `pqc` build, 32
/// otherwise — computed through the multi-hash builder. The digest never
/// rides the wire: the prover and the verifier re-derive it from the
/// same material.
///
/// # Errors
///
/// Reports [`ProviderError::Mpcith`] when the digest build fails or when
/// the digest does not come out exactly [`DIGEST_LEN`] octets.
fn material_digest(bytes: &[u8]) -> Result<[u8; DIGEST_LEN], ProviderError> {
    let mut builder =
        multi_hash::Builder::new(DIGEST_CODEC).map_err(|e| ProviderError::Mpcith(e.to_string()))?;
    builder.update(bytes);
    builder.output_len(DIGEST_LEN);
    let digest = builder
        .try_build()
        .map_err(|e| ProviderError::Mpcith(e.to_string()))?
        .as_ref()
        .to_vec();
    <[u8; DIGEST_LEN]>::try_from(digest.as_slice()).map_err(|_| {
        ProviderError::Mpcith("the material digest does not fit its octet frame".to_string())
    })
}

/// the 32-octet coupling digest the engine receives
///
/// The engine's coupling digest is a fixed 32-octet input in every
/// profile, and the engine treats the digest as opaque: the prover and
/// the verifier re-derive it from the same material, and the engine
/// uses the bytes to couple its transcript alone. The coupling squeezes
/// the [`DIGEST_LEN`]-octet digest of the material down to its first 32
/// octets, so every build's coupling rides one digest rule and the
/// non-`pqc` coupling is the digest itself.
///
/// # Errors
///
/// Reports [`ProviderError::Mpcith`] when the material digest fails.
fn coupling_digest(bytes: &[u8]) -> Result<[u8; 32], ProviderError> {
    let digest = material_digest(bytes)?;
    digest
        .get(..32)
        .and_then(|coupling| <[u8; 32]>::try_from(coupling).ok())
        .ok_or_else(|| {
            ProviderError::Mpcith("the material digest is shorter than 32 octets".to_string())
        })
}

/// unpack the committed bits of the container's public-key octets
///
/// The octets unpack LSB-first within each octet — `bits[k]` is bit
/// `k % 8` of octet `k / 8` — which is the suite-layer packing
/// convention, and the engine packs its tape octets the same way. The
/// engine rejects a bit count outside its output range when the run
/// installs and verifies, so this unpack applies no length cap here.
fn committed_bits(octets: &[u8]) -> Vec<bool> {
    let mut bits = Vec::with_capacity(octets.len() * 8);
    for &octet in octets {
        for bit in 0..8u32 {
            bits.push(((octet >> bit) & 1) == 1);
        }
    }
    bits
}

/// the MPC-in-the-head check the provider serves
///
/// The check decodes the circuit steps, installs the reconstructed
/// circuit over the named parameters, and verifies the proof: its Fiat-
/// Shamir seed is the named seed, and its committed-relation digest is
/// the digest codec rule over exactly the public-key octets the
/// container names, the committed bits the proof commits to. A proof
/// that fails its engine verify reports a failed check, and every
/// failure on the way to the engine reports a cannot-run error.
///
/// # Errors
///
/// Reports [`ProviderError::Mpcith`] for a circuit-steps decode failure,
/// a seed outside its 32-octet frame, a failed engine install, and a
/// failed digest build.
pub(super) fn check_mpcith(inputs: &MpcithInputs<'_>) -> Result<Check, ProviderError> {
    let steps = CircuitSteps::decode(inputs.circuit_steps)?;
    let seed = <[u8; 32]>::try_from(inputs.seed)
        .map_err(|_| ProviderError::Mpcith("the Fiat-Shamir seed is not 32 octets".to_string()))?;
    let coupling = coupling_digest(inputs.public_key)?;
    let engine = Kkw18::new(steps.params(), steps.circuit().as_ref(), seed, coupling)
        .map_err(|e| ProviderError::Mpcith(e.to_string()))?;
    let bits = committed_bits(inputs.public_key);
    Ok(if engine.verify(inputs.proof, &bits).is_ok() {
        Check::pass(None)
    } else {
        Check::fail()
    })
}

// ===== the KEM proof of possession =====

/// the ML-KEM suite of one ML-KEM key codec
///
/// The key-generation circuit suite of the build covers the ML-KEM-768
/// and ML-KEM-1024 suites over their public and secret key codecs. Every
/// other registered KEM codec carries no circuit machinery, so its
/// publication fails closed.
fn suite_for_kem_codec(codec: multi_codec::Codec) -> Option<MlKemSuite> {
    match codec {
        multi_codec::Codec::Mlkem768Pub | multi_codec::Codec::Mlkem768Priv => {
            Some(MlKemSuite::MlKem768)
        }
        multi_codec::Codec::Mlkem1024Pub | multi_codec::Codec::Mlkem1024Priv => {
            Some(MlKemSuite::MlKem1024)
        }
        _ => None,
    }
}

/// the proof bytes of one KEM possession proof
///
/// The held key's seed pair `d || z` is the witness of the ML-KEM
/// key-generation circuit, and the published public key is the
/// statement. The proof binds to the Fiat-Shamir seed of the challenge
/// and to the committed-relation digest of the statement octets, so a
/// verify over the same challenge and the same published key accepts
/// exactly the proof the held seed pair derives.
///
/// The engine parameters are the canonical sound set
/// [`KkwParams::picnic3_l1`], whose proof size stays inside the
/// container cap of the registered suite.
///
/// # Errors
///
/// Reports [`ProviderError::PossessionUnsupported`] for a key codec
/// whose suite the build carries no circuit machinery for, and
/// [`ProviderError::KeyMaterial`] for a held key whose seed octets miss
/// the circuit frame or whose derivation misses the published key, and
/// [`ProviderError::CodecDecode`] for a handle whose public key does
/// not parse, and [`ProviderError::Mpcith`] for a challenge outside its
/// 32-octet frame and for every engine rejection.
pub(super) fn prove_kem_possession(
    key: &Multikey,
    key_handle: &[u8],
    challenge: &[u8],
) -> Result<Vec<u8>, ProviderError> {
    let Some(suite) = suite_for_kem_codec(key.codec()) else {
        return Err(ProviderError::PossessionUnsupported { codec: key.codec() });
    };
    // the witness: the seed pair of the held key, exactly 64 octets
    let Some(seed) = key.attributes.get(&AttrId::KeyData) else {
        return Err(ProviderError::KeyMaterial(
            "the held KEM key carries no key data".to_string(),
        ));
    };
    if seed.len() != SEED_BYTES {
        return Err(ProviderError::KeyMaterial(format!(
            "the held KEM key's seed carries {} octets, and the key-generation circuit takes {SEED_BYTES}",
            seed.len()
        )));
    }
    // the statement: the published public key the handle names
    let public = crate::serde::decode_multikey(key_handle)
        .map_err(|_| ProviderError::CodecDecode("possession public key"))?;
    let Some(ek) = public.attributes.get(&AttrId::KeyData) else {
        return Err(ProviderError::KeyMaterial(
            "the published KEM key carries no key data".to_string(),
        ));
    };
    // the seed pair regenerates the published key: a held key whose
    // derivation misses the statement is a wrong-key case
    let circuit = MlKemCircuit::new(suite);
    let derived = evaluate_keygen(&circuit, seed.as_slice())
        .map_err(|error| ProviderError::KeyMaterial(error.to_string()))?;
    if derived.as_slice() != ek.as_slice() {
        return Err(ProviderError::KeyMaterial(
            "the held KEM key's derivation does not re-derive the published key".to_string(),
        ));
    }
    // the binding pair: the challenge is the 32-octet FS seed, and the
    // committed-relation digest rules over the published octets
    let seed_fs = <[u8; 32]>::try_from(challenge).map_err(|_| {
        ProviderError::Mpcith("the possession challenge is not 32 octets".to_string())
    })?;
    let coupling = coupling_digest(ek.as_slice())?;
    let engine = Kkw18::new(KkwParams::picnic3_l1(), &circuit, seed_fs, coupling)
        .map_err(|error| ProviderError::Mpcith(error.to_string()))?;
    let witness = Zeroizing::new(committed_bits(seed.as_slice()));
    let statement = committed_bits(ek.as_slice());
    engine
        .prove(&witness, &statement)
        .map_err(|error| ProviderError::Mpcith(error.to_string()))
}

/// the check of one KEM possession proof
///
/// The check re-installs the key-generation circuit of the published
/// key's suite and verifies the proof over the published octets as its
/// statement, with the challenge as the Fiat-Shamir seed and the
/// committed-relation digest rule over the published octets as its
/// binding. A KEM codec whose suite carries no circuit machinery
/// reports the unsupported error.
///
/// # Errors
///
/// Reports [`ProviderError::PossessionUnsupported`] for a key codec
/// whose suite the build carries no circuit machinery for, and
/// [`ProviderError::Mpcith`] for a challenge outside its 32-octet
/// frame, for a failed engine install, and for a failed digest build.
pub(super) fn check_kem_possession(
    proof: &[u8],
    challenge: &[u8],
    public_key: &[u8],
) -> Result<Check, ProviderError> {
    let public = crate::serde::decode_multikey(public_key)
        .map_err(|_| ProviderError::CodecDecode("possession public key"))?;
    let Some(suite) = suite_for_kem_codec(public.codec()) else {
        return Err(ProviderError::PossessionUnsupported {
            codec: public.codec(),
        });
    };
    let Some(ek) = public.attributes.get(&AttrId::KeyData) else {
        return Err(ProviderError::KeyMaterial(
            "the published KEM key carries no key data".to_string(),
        ));
    };
    let seed_fs = <[u8; 32]>::try_from(challenge).map_err(|_| {
        ProviderError::Mpcith("the possession challenge is not 32 octets".to_string())
    })?;
    let circuit = MlKemCircuit::new(suite);
    let coupling = coupling_digest(ek.as_slice())?;
    let engine = Kkw18::new(KkwParams::picnic3_l1(), &circuit, seed_fs, coupling)
        .map_err(|error| ProviderError::Mpcith(error.to_string()))?;
    let statement = committed_bits(ek.as_slice());
    Ok(if engine.verify(proof, &statement).is_ok() {
        Check::pass(None)
    } else {
        Check::fail()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the binding seed the engine tests share
    const BINDING_SEED: [u8; 32] = [0u8; 32];
    /// the sound parameter set of the tests
    const PINS: KkwParams = KkwParams::picnic3_l1();

    /// a fixture circuit the descriptor tests capture and reconstruct
    #[derive(Debug, Clone)]
    struct FixtureCircuit {
        inputs: u32,
        gates: Vec<Gate>,
        outputs: Vec<u32>,
    }

    impl FixtureCircuit {
        /// the mixed-gate circuit: all five gate variants, three output
        /// wires, three AND gates
        fn mixed() -> Self {
            Self {
                inputs: 5,
                gates: vec![
                    Gate::Xor { a: 0, b: 1 },           // 5
                    Gate::Const(true),                  // 6
                    Gate::XorConst { a: 2, c: true },   // 7
                    Gate::And { a: 5, b: 7 },           // 8
                    Gate::Not { a: 3 },                 // 9
                    Gate::And { a: 8, b: 9 },           // 10
                    Gate::Xor { a: 10, b: 4 },          // 11
                    Gate::XorConst { a: 11, c: false }, // 12
                    Gate::And { a: 11, b: 7 },          // 13
                ],
                outputs: vec![8, 12, 13],
            }
        }

        /// the smallest sound shape: one AND gate
        fn one_and() -> Self {
            Self {
                inputs: 2,
                gates: vec![Gate::And { a: 0, b: 1 }],
                outputs: vec![2],
            }
        }

        /// an AND-free circuit over the constant, negation, and
        /// constant-XOR variants only
        fn no_and() -> Self {
            Self {
                inputs: 2,
                gates: vec![
                    Gate::Const(true),                 // 2
                    Gate::Not { a: 0 },                // 3
                    Gate::XorConst { a: 1, c: false }, // 4
                ],
                outputs: vec![4],
            }
        }

        /// an AND gate beside a constant-XOR gate: the fixture of the
        /// digest and non-canonical form checks
        fn const_xor() -> Self {
            Self {
                inputs: 2,
                gates: vec![
                    Gate::And { a: 0, b: 1 },         // 2
                    Gate::XorConst { a: 2, c: true }, // 3
                ],
                outputs: vec![3],
            }
        }

        /// one AND gate and seven constant-flow gates: the eight output
        /// wires unpack exactly one committed octet
        fn eight_outputs() -> Self {
            Self {
                inputs: 8,
                gates: vec![
                    Gate::And { a: 0, b: 1 },         // 8
                    Gate::Const(true),                // 9
                    Gate::Not { a: 2 },               // 10
                    Gate::Xor { a: 3, b: 4 },         // 11
                    Gate::XorConst { a: 5, c: true }, // 12
                    Gate::Const(false),               // 13
                    Gate::Not { a: 6 },               // 14
                    Gate::Not { a: 7 },               // 15
                ],
                outputs: vec![8, 9, 10, 11, 12, 13, 14, 15],
            }
        }
    }

    impl Circuit for FixtureCircuit {
        fn num_inputs(&self) -> u32 {
            self.inputs
        }

        fn gates(&self) -> &[Gate] {
            &self.gates
        }

        fn output_wires(&self) -> &[u32] {
            &self.outputs
        }

        fn clone_box(&self) -> Box<dyn Circuit> {
            Box::new(self.clone())
        }
    }

    /// the wire value as an index into the wire vector
    fn wire(value: u32) -> usize {
        value as usize
    }

    /// simulate the circuit on the input bits and return the committed
    /// bits over the output wires
    fn evaluate(circuit: &dyn Circuit, inputs: &[bool]) -> Vec<bool> {
        let mut wires: Vec<bool> = inputs.to_vec();
        for gate in circuit.gates() {
            match *gate {
                Gate::Xor { a, b } => wires.push(wires[wire(a)] ^ wires[wire(b)]),
                Gate::And { a, b } => wires.push(wires[wire(a)] & wires[wire(b)]),
                Gate::Not { a } => wires.push(!wires[wire(a)]),
                Gate::Const(value) => wires.push(value),
                Gate::XorConst { a, c } => wires.push(wires[wire(a)] ^ c),
                _ => {}
            }
        }
        circuit
            .output_wires()
            .iter()
            .map(|&value| wires[wire(value)])
            .collect()
    }

    /// the varuint octets of one wire field
    fn varuint(value: u64) -> Vec<u8> {
        Vec::from(Varuint(value))
    }

    /// the canonical material bytes of one fixture circuit
    fn material_of(circuit: &dyn Circuit, params: KkwParams) -> Vec<u8> {
        build_material(
            params,
            circuit.num_inputs(),
            circuit.gates(),
            circuit.output_wires(),
        )
        .expect("the fixture circuit material builds")
    }

    /// the circuit steps capture round-trips through its wire form, and
    /// the reconstructed circuit serves the engine contract
    #[test]
    fn test_circuit_steps_round_trip_carries_the_wire() {
        let circuit = FixtureCircuit::mixed();
        let material = material_of(&circuit, PINS);
        let decoded = CircuitSteps::decode(&material).expect("the material decodes");
        assert_eq!(decoded.params(), PINS);

        let rebuilt = decoded.circuit();
        assert_eq!(rebuilt.num_inputs(), circuit.num_inputs());
        assert_eq!(rebuilt.gates(), circuit.gates());
        assert_eq!(rebuilt.output_wires(), circuit.output_wires());
    }

    /// a tampered gate tag rejects: the flipped and-gate tag strips the
    /// family's only soundness lever, and the parse rejects closed
    #[test]
    fn test_tampered_gate_tag_rejects() {
        let material = material_of(&FixtureCircuit::const_xor(), PINS);

        // the and-gate tag flips to the xor variant: the material still
        // parses in canonical form, so the parse's and-gate rule rejects
        let and_tag = gate_tag_offset();
        let mut tampered = material.clone();
        tampered[and_tag] ^= 0x01;
        let err = CircuitSteps::decode(&tampered).unwrap_err();
        assert!(
            matches!(err, ProviderError::Mpcith(text) if text.contains("no and gate")),
            "expected the soundness rejection"
        );
    }

    /// the byte offset of the first gate tag in a captured material
    ///
    /// The offset counts the version field, the three parameter fields,
    /// the input count, and the gate count, each one octet in the fields
    /// of the small test circuits.
    fn gate_tag_offset() -> usize {
        varuint(FRAMING_VERSION).len()
            + varuint(u64::from(PINS.parties)).len()
            + varuint(u64::from(PINS.instances)).len()
            + varuint(u64::from(PINS.checked)).len()
            + varuint(2).len()
            + varuint(1).len()
    }

    /// the parse rejects malformed and non-canonical materials
    #[test]
    fn test_parse_rejects_malformed_and_non_canonical_material() {
        let material = material_of(&FixtureCircuit::one_and(), PINS);
        assert!(
            CircuitSteps::decode(&[]).is_err(),
            "the empty material rejects"
        );

        // an unknown framing version rejects
        let mut bad = material.clone();
        bad[0] = 2;
        assert!(
            CircuitSteps::decode(&bad)
                .unwrap_err()
                .to_string()
                .contains("framing version")
        );

        // a truncated material rejects
        assert!(CircuitSteps::decode(&material[..8]).is_err());

        // a constant bit above 1 names the same content non-canonically
        // and rejects at the digest rule
        let mut non_canonical = material_of(&FixtureCircuit::const_xor(), PINS);
        let const_bit = non_canonical.len() - 3;
        non_canonical[const_bit] = 2;
        let err = CircuitSteps::decode(&non_canonical).unwrap_err();
        assert!(
            matches!(err, ProviderError::Mpcith(text) if text.contains("digest does not match")),
            "expected the non-canonical rejection"
        );

        // a gate set without an AND gate rejects at the parse
        let and_free = material_of(&FixtureCircuit::no_and(), PINS);
        assert!(
            CircuitSteps::decode(&and_free).is_err(),
            "the and-gate rule rejects the material"
        );
    }

    /// the gate cap bounds the decode work, and output wires outside the
    /// wire space reject
    #[test]
    fn test_parse_rejects_the_gate_cap_and_foreign_output_wires() {
        let bytes = material_of(&FixtureCircuit::one_and(), PINS);

        // the gate count sits right before the first gate tag. Splice a
        // count above the cap in its place
        let gate_count_len = varuint(1).len();
        let count_start = gate_tag_offset() - gate_count_len;
        let mut over_cap = Vec::new();
        over_cap.extend_from_slice(&bytes[..count_start]);
        over_cap.extend_from_slice(&varuint(CAP_GATES + 1));
        over_cap.extend_from_slice(&bytes[count_start + gate_count_len..]);
        let err = CircuitSteps::decode(&over_cap).unwrap_err();
        assert!(
            err.to_string().contains("gate count above"),
            "expected the gate-cap rejection"
        );

        // the one-and circuit carries the wire space {0, 1, 2}. Splice
        // an output wire of 3 in place of the trailing output wire
        let tag_len = varuint(1).len();
        let args_len = varuint(0).len() + varuint(1).len();
        let out_count_len = varuint(1).len();
        let out_wire_start = gate_tag_offset() + tag_len + args_len + out_count_len;
        let out_wire_end = out_wire_start + varuint(2).len();
        let mut foreign = Vec::new();
        foreign.extend_from_slice(&bytes[..out_wire_start]);
        foreign.extend_from_slice(&varuint(3));
        foreign.extend_from_slice(&bytes[out_wire_end..]);
        let err = CircuitSteps::decode(&foreign).unwrap_err();
        assert!(
            err.to_string().contains("wire space"),
            "expected the wire-space rejection"
        );
    }

    /// the provider check verifies a proof its creator built over the
    /// identical binding pair
    #[test]
    fn test_check_mpcith_verifies_a_committed_proof() {
        // the eight-output circuit: the committed relation covers exactly
        // one octet
        let circuit = FixtureCircuit::eight_outputs();
        let material = material_of(&circuit, PINS);
        let witness = [true, true, false, false, true, false, true, false];
        let committed = evaluate(&circuit, &witness);
        assert_eq!(committed.len(), 8);
        // the committed bits pack the committed octet LSB-first
        let public_key =
            [committed.iter().enumerate().fold(
                0u8,
                |acc, (index, &bit)| {
                    if bit { acc | (1 << index) } else { acc }
                },
            )];
        let coupling = coupling_digest(&public_key).expect("the coupling digest builds");
        let prover =
            Kkw18::new(PINS, &circuit, BINDING_SEED, coupling).expect("the circuit installs");
        let proof = prover
            .prove(&witness, &committed)
            .expect("the engine proves");

        let inputs = MpcithInputs {
            proof: &proof,
            seed: &BINDING_SEED,
            public_key: &public_key,
            circuit_steps: &material,
        };
        let check = check_mpcith(&inputs).expect("the check runs");
        assert!(check.passed());

        // one flipped committed bit fails the committed relation
        let foreign = [public_key[0] ^ 0x01];
        let foreign_check = check_mpcith(&MpcithInputs {
            proof: &proof,
            seed: &BINDING_SEED,
            public_key: &foreign,
            circuit_steps: &material,
        })
        .expect("the check runs");
        assert!(!foreign_check.passed());

        // a seed outside its 32-octet frame is a cannot-run error
        let err = check_mpcith(&MpcithInputs {
            proof: &proof,
            seed: &[0xAA; 31],
            public_key: &public_key,
            circuit_steps: &material,
        })
        .unwrap_err();
        assert!(
            matches!(err, ProviderError::Mpcith(text) if text.contains("32 octets")),
            "expected the seed-frame rejection"
        );
    }

    /// the committed bits unpack LSB-first within each octet
    #[test]
    fn test_committed_bits_unpack_lsb_first() {
        assert_eq!(
            committed_bits(&[0x01]),
            vec![true, false, false, false, false, false, false, false]
        );
        assert_eq!(
            committed_bits(&[0x02]),
            vec![false, true, false, false, false, false, false, false]
        );
        assert_eq!(committed_bits(&[0x80, 0x01]).len(), 16);
        assert!(!committed_bits(&[0x80])[6]);
        assert!(committed_bits(&[0x80])[7]);
    }
}
