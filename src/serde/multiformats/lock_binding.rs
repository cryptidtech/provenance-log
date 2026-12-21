// SPDX-License-Identifier: Apache-2.0

//! The multiformats wire form of a [`LockBinding`]
//!
//! Present only with the `multiformats` feature. A binding is not a
//! standalone wire type of the multiformats form: it rides the entry
//! wire as the varbytes envelope of the name path, and then the
//! varbytes envelope that bounds the lock container. The encode of the
//! binding is the wire the known-answer vectors pin, and it moves here
//! out of the core type file untouched. The decode of the binding ride
//! sits in the entry module, whose loop checks the ascending path
//! order between one binding frame and the next.

use crate::lock::LockBinding;
use multi_trait::EncodeIntoBuffer as _;

/// the binding of one entry into the entry wire: the path envelope, and
/// then the container envelope
///
/// The entry body calls this, in the ascending path order the binding
/// list of the entry enforces.
pub fn encode_into_buffer(binding: &LockBinding, out: &mut Vec<u8>) {
    binding.path().encode_into_buffer(out);
    let container = binding.lock().encode();
    crate::entry::wire_count(container.len()).encode_into_buffer(out);
    out.extend_from_slice(&container);
}
