// SPDX-License-Identifier: FSL-1.1
use crate::{log::SIGIL, Entry, Log};
use multi_cid::Cid;
use multi_trait::EncodeIntoBuffer;
use serde::ser::{self, SerializeStruct};

/// Serialize instance of [`crate::Log`]
impl ser::Serialize for Log {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let mut ss = serializer.serialize_struct(SIGIL.as_str(), 6)?;
            ss.serialize_field("version", &self.version.as_u64())?;
            ss.serialize_field("vlad", &self.vlad)?;
            ss.serialize_field("first_lock", &self.first_lock)?;
            ss.serialize_field("foot", &self.foot)?;
            ss.serialize_field("head", &self.head)?;
            ss.serialize_field(
                "entries",
                &self.entries.iter().collect::<Vec<(&Cid, &Entry)>>(),
            )?;
            ss.end()
        } else {
            let mut v = Vec::new();
            self.encode_into_buffer(&mut v);
            serializer.serialize_bytes(v.as_slice())
        }
    }
}
