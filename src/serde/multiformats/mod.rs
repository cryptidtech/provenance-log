// SPDX-License-Identifier: Apache-2.0

//! The multiformats wire form of the provenance log
//!
//! Present only with the `multiformats` feature. The multiformats form
//! frames every wire type behind the sigil octets: the varuint of the
//! [the provenance-log-entry codec](multi_codec::Codec::ProvenanceLogEntry)
//! code, and then the fields of the type, one canonical varuint at a
//! time. The framing code of this module holds the known-answer bytes
//! of the crate, and the both-forms builds keep its frames under the
//! default form.

pub(crate) mod entry;
pub(crate) mod lock_binding;
pub(crate) mod log;
pub(crate) mod op;
