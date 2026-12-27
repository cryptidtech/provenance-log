#![no_main]

use libfuzzer_sys::fuzz_target;
use provenance_log::Log;
use provenance_log::limits::MAX_ENTRIES_PER_LOG;
// The strict whole-frame rule of the log wire form: the decode accepts
// exactly one log frame, whose sigil varint opens it and whose
// entries the decode reads to the last octet, and everything else is a
// structured `Error`, never a panic. The decode of an accepted log
// rebuilds the site's one-time record from the entries the log
// carries, whose replay the decode runs, and the accepted log
// re-encodes into wire bytes that cannot outgrow the input that
// carried it, re-decodes to the same links and entries, and
// re-encodes byte-identically.
fuzz_target!(|data: &[u8]| {
    if let Ok(log) = Log::try_from(data) {
        assert!(log.entries.len() <= MAX_ENTRIES_PER_LOG);
        let wire: Vec<u8> = Vec::from(log.clone());
        assert!(wire.len() <= data.len());
        let again = Log::try_from(wire.as_ref()).expect("wire re-encode re-decodes");
        assert_eq!(again.vlad, log.vlad);
        assert_eq!(again.foot, log.foot);
        assert_eq!(again.head, log.head);
        assert_eq!(again.entries.len(), log.entries.len());
        let stable: Vec<u8> = Vec::from(again);
        assert_eq!(stable, wire, "the canonical re-encode stands");
    }
});
