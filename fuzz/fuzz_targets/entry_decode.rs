#![no_main]

use libfuzzer_sys::fuzz_target;
use provenance_log::Entry;

// The strict whole-frame rule of the entry wire form: `TryFrom<&[u8]>`
// accepts exactly one entry, whose frame the decode reads to the last
// octet, and whose forms the decode caps bind, and nothing else; every
// other input is a structured `Error`, never a panic. An accepted
// entry re-encodes into wire bytes that cannot outgrow the input that
// carried it, re-decodes to the same content address, and re-encodes
// byte-identically, so the canonical form stands.
fuzz_target!(|data: &[u8]| {
    if let Ok(entry) = Entry::try_from(data) {
        let wire: Vec<u8> = Vec::from(entry.clone());
        assert!(wire.len() <= data.len());
        let again = Entry::try_from(wire.as_ref()).expect("wire re-encode re-decodes");
        assert_eq!(again.address(), entry.address());
        let stable: Vec<u8> = Vec::from(again);
        assert_eq!(stable, wire, "the canonical re-encode stands");
    }
});
