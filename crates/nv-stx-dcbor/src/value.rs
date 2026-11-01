//! The value model of `nvstx-dcbor-v1` (SEAM-02 §3.16b E1): only these eight kinds exist.

/// A CBOR data item allowed by `nvstx-dcbor-v1`. Floats, tags, `undefined` and other simple values have no variant,
/// so they cannot be built or returned (SEAM-02 §3.16b E1, D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DValue {
    /// Major type 0: an unsigned integer.
    Uint(u64),
    /// Major type 1: the negative integer `-1 - n`.
    Nint(u64),
    /// Major type 2: a definite-length byte string.
    Bytes(Vec<u8>),
    /// Major type 3: a definite-length UTF-8 text string.
    Text(String),
    /// Major type 4: a definite-length array.
    Array(Vec<DValue>),
    /// Major type 5: a definite-length map. [`crate::encode`] sorts the entries by their encoded key; the order here
    /// does not matter on encode, and [`crate::decode`] returns the entries in encoded-key order.
    Map(Vec<(DValue, DValue)>),
    /// `false` (0xf4) or `true` (0xf5).
    Bool(bool),
    /// `null` (0xf6).
    Null,
}

impl DValue {
    /// A text item from a `&str`.
    pub fn text(s: &str) -> Self {
        DValue::Text(s.to_owned())
    }

    /// The value under `key` when `self` is a map.
    pub fn get(&self, key: &DValue) -> Option<&DValue> {
        match self {
            DValue::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The value under the text key `key` when `self` is a map.
    pub fn get_text(&self, key: &str) -> Option<&DValue> {
        match self {
            DValue::Map(entries) => entries
                .iter()
                .find(|(k, _)| matches!(k, DValue::Text(t) if t == key))
                .map(|(_, v)| v),
            _ => None,
        }
    }
}
