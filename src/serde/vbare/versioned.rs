// SPDX-License-Identifier: Apache-2.0

//! The versioned envelopes of the provenance log schemas: one enum with
//! one variant per schema version, for every top-level schema type of
//! the crate.
//!
//! Nothing precedes version 1, so every `decode_version` and
//! `encode_version` rejects, and the sealed framing of the latest
//! version carries the work.

use ::vbare::{Bytes, DecodeError, DecodeErrorKind, EncodeError, Sink, Versioned};

use super::{entry_v1, lock_binding_v1, log_v1, op_v1, value_v1};

macro_rules! versioned {
    ($name:ident, $doc:expr, $body:ty) => {
        #[doc = $doc]
        #[derive(Clone, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            /// The value, as the `v1.bare` schema writes it.
            V1($body),
        }

        impl Versioned for $name {
            type Latest = $body;

            /// The newest schema version, `v1.bare`.
            const LATEST: u16 = 1;

            fn wrap_latest(latest: Self::Latest) -> Self {
                Self::V1(latest)
            }

            fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
                match self {
                    Self::V1(body) => Ok(body),
                }
            }

            /// Nothing precedes version 1, so no older body decodes.
            fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
                Err(DecodeError::with_detail(
                    DecodeErrorKind::UnsupportedVersion,
                    0,
                    format!("version {version}, latest is {}", Self::LATEST),
                ))
            }

            /// Nothing precedes version 1, so no older body encodes.
            fn encode_version<S: Sink>(
                &self,
                version: u16,
                _out: &mut S,
            ) -> Result<(), EncodeError> {
                Err(EncodeError::UnsupportedVersion(version))
            }
        }
    };
}

versioned!(
    EntryVersioned,
    "The top-level `entry` value, at one schema version.",
    entry_v1::Entry
);
versioned!(
    EntryBodyVersioned,
    "The nested body of one `entry` value, at one schema version.",
    entry_v1::EntryBody
);
versioned!(
    OpVersioned,
    "The top-level `op` value, at one schema version.",
    op_v1::Op
);
versioned!(
    ValueVersioned,
    "The top-level `value` value, at one schema version.",
    value_v1::Value
);
versioned!(
    LockBindingVersioned,
    "The top-level `lock_binding` value, at one schema version.",
    lock_binding_v1::LockBinding
);
versioned!(
    LogVersioned,
    "The top-level `log` value, at one schema version.",
    log_v1::Log
);
