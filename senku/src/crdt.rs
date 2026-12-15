//! CRDT documents via `yrs` (Yjs-compatible v1 updates, spec 5, 6.2). A
//! document holds a `content` text and a `fields` string map; the persisted
//! state in `docs.state` is the full document state prefixed with a magic
//! marker so it never collides with LWW JSON envelopes.

use yrs::updates::decoder::Decode;
use yrs::{Doc, GetString, Map, ReadTxn, Text, Transact, Update};

use crate::error::{Error, Result};

pub(crate) const TEXT_ROOT: &str = "content";
pub(crate) const FIELDS_ROOT: &str = "fields";
const STATE_MAGIC: &[u8] = b"\x00senku-crdt-v1";

/// True when a stored docs.state blob is a CRDT state (vs an LWW envelope).
pub(crate) fn is_crdt_state(state: &[u8]) -> bool {
    state.starts_with(STATE_MAGIC)
}

/// The update payload inside a stored CRDT state blob.
pub(crate) fn state_payload(state: &[u8]) -> Option<&[u8]> {
    state.strip_prefix(STATE_MAGIC)
}

pub(crate) struct CrdtDoc {
    doc: Doc,
}

impl CrdtDoc {
    pub(crate) fn new() -> CrdtDoc {
        CrdtDoc { doc: Doc::new() }
    }

    pub(crate) fn from_state(state: &[u8]) -> Result<CrdtDoc> {
        let crdt = CrdtDoc { doc: Doc::new() };
        let payload = state
            .strip_prefix(STATE_MAGIC)
            .ok_or_else(|| Error::InvalidOp("not a CRDT state blob".into()))?;
        if !payload.is_empty() {
            crdt.apply_update(payload)?;
        }
        Ok(crdt)
    }

    /// Full document state (state-as-update from an empty vector).
    pub(crate) fn save_state(&self) -> Vec<u8> {
        let mut bytes = STATE_MAGIC.to_vec();
        bytes.extend_from_slice(&self.doc.transact().encode_state_as_update_v1(
            &yrs::StateVector::default(),
        ));
        bytes
    }

    pub(crate) fn apply_update(&self, update: &[u8]) -> Result<()> {
        let decoded = Update::decode_v1(update)
            .map_err(|e| Error::InvalidOp(format!("bad crdt update: {e}")))?;
        self.doc
            .transact_mut()
            .apply_update(decoded)
            .map_err(|e| Error::InvalidOp(format!("crdt update rejected: {e}")))
    }

    /// A cheap pre-check that an update decodes at all.
    pub(crate) fn update_decodes(update: &[u8]) -> bool {
        Update::decode_v1(update).is_ok()
    }

    pub(crate) fn text(&self) -> String {
        let text = self.doc.get_or_insert_text(TEXT_ROOT);
        text.get_string(&self.doc.transact())
    }

    /// Replace the text content with `new`, emitting only the delta between
    /// the current content and `new` (common prefix/suffix diff). Returns
    /// the update bytes, empty when nothing changed.
    pub(crate) fn set_text(&self, new: &str) -> Result<Vec<u8>> {
        let old = self.text();
        // refs must be taken before the transaction: get_or_insert_* also
        // locks the store and would deadlock inside transact_mut
        let text = self.doc.get_or_insert_text(TEXT_ROOT);
        let mut txn = self.doc.transact_mut();
        let (keep_prefix, keep_suffix) = common_affix(&old, new);
        let removed = old.len() - keep_prefix - keep_suffix;
        if removed > 0 {
            text.remove_range(&mut txn, keep_prefix as u32, removed as u32);
        }
        let inserted = &new[keep_prefix..new.len() - keep_suffix];
        if !inserted.is_empty() {
            text.insert(&mut txn, keep_prefix as u32, inserted);
        }
        if removed == 0 && inserted.is_empty() {
            return Ok(Vec::new());
        }
        Ok(txn.encode_update_v1())
    }

    pub(crate) fn set_field(&self, key: &str, value: &str) -> Result<Vec<u8>> {
        let map = self.doc.get_or_insert_map(FIELDS_ROOT);
        let mut txn = self.doc.transact_mut();
        map.insert(&mut txn, key, value);
        Ok(txn.encode_update_v1())
    }

    pub(crate) fn field(&self, key: &str) -> Option<String> {
        let map = self.doc.get_or_insert_map(FIELDS_ROOT);
        match map.get(&self.doc.transact(), key) {
            Some(yrs::Out::Any(yrs::Any::String(s))) => Some(s.to_string()),
            Some(other) => Some(format!("{other:?}")),
            None => None,
        }
    }
}

/// Longest common prefix/suffix in bytes, cut to char boundaries.
fn common_affix(old: &str, new: &str) -> (usize, usize) {
    let mut prefix = 0;
    for (a, b) in old.bytes().zip(new.bytes()) {
        if a != b {
            break;
        }
        prefix += 1;
    }
    // back off to a char boundary in both strings
    while prefix > 0
        && (!old.is_char_boundary(prefix) || !new.is_char_boundary(prefix))
    {
        prefix -= 1;
    }
    let mut suffix = 0;
    for (a, b) in old.bytes().rev().zip(new.bytes().rev()) {
        if suffix >= old.len() - prefix || suffix >= new.len() - prefix {
            break;
        }
        if a != b {
            break;
        }
        suffix += 1;
    }
    while suffix > 0
        && (!old.is_char_boundary(old.len() - suffix)
            || !new.is_char_boundary(new.len() - suffix))
    {
        suffix -= 1;
    }
    (prefix, suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_roundtrip_and_delta() {
        let long_text = format!("{}\n", (0..40).map(|i| format!("line {i} of the note")).collect::<Vec<_>>().join("\n"));
        let d = CrdtDoc::new();
        let upd = d.set_text(&long_text).unwrap();
        assert!(!upd.is_empty());
        assert_eq!(d.text(), long_text);

        // a small edit of a long document produces a much smaller delta
        let edited = long_text.replace("line 7 of the note", "line 7 of THE note");
        let delta = d.set_text(&edited).unwrap();
        assert!(
            delta.len() * 4 < upd.len(),
            "delta {}B must be well below the initial update {}B",
            delta.len(),
            upd.len()
        );
        assert_eq!(d.text(), edited);

        // no change -> no update bytes
        assert!(d.set_text(&edited).unwrap().is_empty());
    }

    #[test]
    fn unicode_boundaries() {
        let d = CrdtDoc::new();
        d.set_text("привет мир").unwrap();
        d.set_text("привет, мир!").unwrap();
        assert_eq!(d.text(), "привет, мир!");
        let d2 = CrdtDoc::new();
        d2.set_text("日本語テキスト").unwrap();
        d2.set_text("日本語のテキスト").unwrap();
        assert_eq!(d2.text(), "日本語のテキスト");
    }

    #[test]
    fn state_roundtrip_and_merge() {
        let a = CrdtDoc::new();
        let a_upd = a.set_text("hello world").unwrap();

        let b = CrdtDoc::new();
        b.apply_update(&a_upd).unwrap();
        assert_eq!(b.text(), "hello world");

        // concurrent edits on both sides
        let a_edit = a.set_text("hello brave world").unwrap();
        let b_edit = b.set_text("hello world!").unwrap();

        a.apply_update(&b_edit).unwrap();
        b.apply_update(&a_edit).unwrap();

        assert_eq!(a.text(), b.text(), "CRDT states must converge");
        assert_eq!(a.text(), "hello brave world!");

        // persistence roundtrip
        let saved = a.save_state();
        assert!(is_crdt_state(&saved));
        let restored = CrdtDoc::from_state(&saved).unwrap();
        assert_eq!(restored.text(), a.text());
    }

    #[test]
    fn same_line_edits_both_visible() {
        let base = CrdtDoc::new();
        let base_upd = base.set_text("one two three").unwrap();

        let a = CrdtDoc::new();
        a.apply_update(&base_upd).unwrap();
        let b = CrdtDoc::new();
        b.apply_update(&base_upd).unwrap();

        let a_edit = a.set_text("ONE two three").unwrap();
        let b_edit = b.set_text("one two THREE").unwrap();
        a.apply_update(&b_edit).unwrap();
        b.apply_update(&a_edit).unwrap();

        assert_eq!(a.text(), "ONE two THREE");
        assert_eq!(b.text(), a.text());
    }

    #[test]
    fn fields_map() {
        let d = CrdtDoc::new();
        let upd = d.set_field("title", "Plan").unwrap();
        assert!(!upd.is_empty());
        assert_eq!(d.field("title").as_deref(), Some("Plan"));

        let other = CrdtDoc::new();
        other.apply_update(&upd).unwrap();
        assert_eq!(other.field("title").as_deref(), Some("Plan"));
        assert_eq!(other.text(), "", "fields and text are independent roots");
    }

    #[test]
    fn garbage_update_detected() {
        assert!(!CrdtDoc::update_decodes(&[0xFF, 0xEE, 0xDD]));
        assert!(CrdtDoc::update_decodes(&CrdtDoc::new().set_text("x").unwrap()));
    }
}
