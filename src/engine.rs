// SPDX-License-Identifier: Apache-2.0

//! The declaration book of the log's lock containers
//!
//! A site files the declaration of each lock container under the
//! container's canonical bytes and resolves the declarations its runs
//! resolve: the acceptance gate resolves the lock containers of a
//! root-changing proposal against the root declaration pattern, and the
//! pairing runs of the replay resolve each governing lock container's
//! declaration from the same book. A container the book does not file
//! runs against the empty declaration.

use multi_proof::Declaration;
use std::collections::BTreeMap;

/// the site-level registry of declared evidence slots, keyed by container
/// bytes
///
/// A site files the declaration of each lock container under the
/// container's canonical bytes and resolves the declaration of the
/// container it runs. The pairing runs and the acceptance gate hold the
/// declaration inputs; the book is the registry the site resolves them
/// from.
#[derive(Clone, Debug, Default)]
pub struct DeclarationBook {
    /// the declarations keyed by the container bytes they carry
    book: BTreeMap<Vec<u8>, Declaration>,
}

impl DeclarationBook {
    /// an empty book
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// file a declaration under the container bytes
    ///
    /// The key is the container's canonical multiproof encoding, the form
    /// the entries carry the containers in.
    ///
    /// # Returns
    ///
    /// The declaration the container bytes carried before, if any.
    pub fn insert(&mut self, container: &[u8], declaration: Declaration) -> Option<Declaration> {
        self.book.insert(container.to_vec(), declaration)
    }

    /// the declaration of the container bytes, if the book files them
    #[must_use]
    pub fn get(&self, container: &[u8]) -> Option<&Declaration> {
        self.book.get(container)
    }

    /// walk the book in ascending container-byte order
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &Declaration)> + '_ {
        self.book
            .iter()
            .map(|(container, declaration)| (container.as_slice(), declaration))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_proof::{Purpose, SchemeClass, Slot};

    #[test]
    fn test_declaration_book_files_and_recovers_by_container_bytes() {
        let declaration = Declaration::from_slots([Slot::admitting(
            [Purpose::LogEventAuthorization.id()],
            [SchemeClass::SingleSigner],
            false,
        )
        .unwrap()])
        .unwrap();

        let mut book = DeclarationBook::new();
        assert!(book.get(b"container-a").is_none());

        // a filing the bytes carry no declaration yet returns none
        assert_eq!(book.insert(b"container-a", declaration.clone()), None);
        assert!(book.get(b"container-a").is_some());

        // a refiling of the same bytes returns the replaced declaration
        assert!(book.insert(b"container-a", Declaration::new()).is_some());

        // unfiled bytes carry nothing
        assert!(book.get(b"container-b").is_none());

        // the walk reports the ascending container-byte order
        book.insert(b"container-c", declaration);
        assert_eq!(
            book.get(b"container-c").map(Declaration::is_empty),
            Some(false)
        );
        let containers: Vec<&[u8]> = book.iter().map(|(container, _)| container).collect();
        assert_eq!(
            containers,
            vec![b"container-a".as_slice(), b"container-c".as_slice()]
        );
    }

    #[test]
    fn test_the_default_book_files_nothing() {
        let book = DeclarationBook::default();
        assert!(book.get(b"container-a").is_none());
        assert_eq!(book.iter().count(), 0);
    }
}
