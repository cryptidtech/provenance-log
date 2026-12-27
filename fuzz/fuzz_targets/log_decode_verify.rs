#![no_main]

use libfuzzer_sys::fuzz_target;
use provenance_log::Log;

// The verification walk of an accepted log: the decode of one log
// frame runs the full replay of the entries it carries, whose reports
// the walk yields in entry order, and every report and every rejection
// is a structured `VerifyReport` or `Error`, never a panic. The walk
// of the decoded log stops at its first rejection, whose rejections
// the chain rules, the run rules, and the anchors name, and the head
// and foot links of the walk's source stand on the log the decode
// built.
fuzz_target!(|data: &[u8]| {
    if let Ok(log) = Log::try_from(data) {
        let foot = log.foot.clone();
        for item in log.verify() {
            match item {
                Ok(report) => {
                    let _ = report.state;
                }
                Err(_) => break,
            }
        }
        assert_eq!(foot, log.foot);
    }
});
