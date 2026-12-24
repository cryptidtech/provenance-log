// SPDX-License-Identifier: Apache-2.0

//! The regeneration switch of the known-answer constants
//!
//! Every known-answer file binds its recomputed constants in marker
//! spans, and this suite consults them. A run without the switch fails
//! on any constant the current code computes differently, and the run
//! reads the pinned values, so the formatter may rewrap the long
//! constant lines in place. A run with `PLOG_KAT_REGEN=1` rewrites each
//! moved span body its own feature set binds, so a deliberate change is
//! one command plus a reviewed diff, and the spans of the other sets
//! stay untouched.

#[path = "signature.rs"]
mod signature;

#[path = "scheme_suite.rs"]
mod scheme_suite;

#[path = "transcript.rs"]
mod transcript;

#[cfg(all(feature = "compat", not(feature = "pqc")))]
#[path = "xeddsa_kat.rs"]
mod xeddsa_kat;

/// the known-answer files of the suite, with their recomputed constants
///
/// The `pqc` builds pin their own names over the transcript suite
/// alone: the codec lists re-pair under the profile, so the rebuilt
/// constants of the codec suites would rewrite the plain and `fips`
/// pins, whose builds the profile leaves untouched. The plain builds
/// recompute every suite.
#[cfg(feature = "pqc")]
fn files() -> Vec<(&'static str, Vec<(&'static str, String)>)> {
    Vec::from([("tests/kat/transcript.rs", transcript::auto_constants())])
}

#[cfg(not(feature = "pqc"))]
fn files() -> Vec<(&'static str, Vec<(&'static str, String)>)> {
    #[allow(unused_mut)]
    let mut files: Vec<(&'static str, Vec<(&'static str, String)>)> = Vec::from([
        ("tests/kat/signature.rs", signature::auto_constants()),
        ("tests/kat/scheme_suite.rs", scheme_suite::auto_constants()),
        ("tests/kat/transcript.rs", transcript::auto_constants()),
    ]);
    #[cfg(feature = "compat")]
    files.push(("tests/kat/xeddsa_kat.rs", xeddsa_kat::auto_constants()));
    files
}

/// the body bytes of one marker span, and the bytes after the span end
fn span<'a>(source: &'a str, name: &str) -> (&'a str, &'a str) {
    let begin = format!("// >>> begin auto constant {name}");
    let end = format!("// <<< end auto constant {name}");
    let span_start = source
        .find(&begin)
        .unwrap_or_else(|| panic!("the {name} span opens"));
    let body_start = span_start + begin.len() + 1;
    let end_start = source[body_start..]
        .find(&end)
        .map_or_else(|| panic!("the {name} span closes"), |at| body_start + at);
    (&source[body_start..end_start], &source[end_start..])
}

/// the pinned value inside one marker span
///
/// The span body holds one `const` binding whose string literal is the
/// pinned hex form, and the reader accepts the one-line and the wrapped
/// layout of the formatter alike, so the comparison carries the value.
fn pinned_value(span_body: &str, name: &str) -> String {
    let open = span_body
        .find('"')
        .unwrap_or_else(|| panic!("the {name} span value opens"));
    let close = span_body
        .rfind('"')
        .unwrap_or_else(|| panic!("the {name} span value closes"));
    String::from(&span_body[open + 1..close])
}

/// rewrites one marker span body with the one constant line
///
/// The span body is the one constant the markers bracket, so the
/// rewrite touches only its own span and every other byte of the file
/// stays in place.
fn rewrite(source: &str, name: &str, value: &str) -> String {
    let (span_body, rest) = span(source, name);
    let prefix_len = source.len() - span_body.len() - rest.len();
    let upper = name.to_uppercase();
    let updated_span = format!("const {upper}: &str = \"{value}\";\n");
    let mut updated = String::with_capacity(source.len() + updated_span.len());
    updated.push_str(&source[..prefix_len]);
    updated.push_str(&updated_span);
    updated.push_str(rest);
    updated
}

#[test]
fn regenerate() {
    let regen = std::env::var("PLOG_KAT_REGEN").is_ok_and(|value| value == "1");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |relative: &str| {
        std::fs::read_to_string(root.join(relative))
            .unwrap_or_else(|why| panic!("the {relative} reads: {why}"))
    };
    // the verify pass: every recomputed constant holds its pinned value
    let mut moved = Vec::new();
    for (relative, constants) in files() {
        let source = read(relative);
        for (name, value) in constants {
            let (span_body, _) = span(&source, name);
            let pinned = pinned_value(span_body, name);
            if pinned != value {
                assert!(
                    regen,
                    "the {name} constant of {relative} moved from {pinned} to {value}: run PLOG_KAT_REGEN=1 over the known-answer suite",
                );
                moved.push((relative, name));
            }
        }
    }
    if !regen {
        assert!(
            moved.is_empty(),
            "the known-answer constants moved: {moved:?}",
        );
        return;
    }
    // the regen pass: every moved span body becomes the one constant line
    for (relative, constants) in files() {
        let source = read(relative);
        let mut updated = source.clone();
        for (name, value) in constants {
            let (span_body, _) = span(&updated, name);
            if pinned_value(span_body, name) == value {
                continue;
            }
            updated = rewrite(&updated, name, &value);
        }
        if updated != source {
            std::fs::write(root.join(relative), updated)
                .unwrap_or_else(|why| panic!("the {relative} span write fails: {why}"));
        }
    }
    // the settled pass: the reread files carry every recomputed value,
    // so a second run rewrites nothing
    for (relative, constants) in files() {
        let source = read(relative);
        for (name, value) in constants {
            let (span_body, _) = span(&source, name);
            assert_eq!(
                pinned_value(span_body, name),
                value,
                "the {name} span of {relative} settles in one pass",
            );
        }
    }
}
