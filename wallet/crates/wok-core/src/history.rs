//! Local history is copied with a proposal. Share completed hours and copy only
//! the affected hash buckets on writes. The wire representation stays a flat map.
use crate::{
    state::{TxRecord, HOUR_MS},
    Hash32,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Debug, Clone, Default)]
struct Page {
    oldest: u64,
    rows: BTreeMap<Hash32, Arc<TxRecord>>,
}

type Hour = BTreeMap<u8, Arc<Page>>;

#[derive(Debug, Clone, Default)]
pub struct History {
    hours: BTreeMap<u64, Arc<Hour>>,
    len: usize,
}

impl History {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn values(&self) -> impl Iterator<Item = &TxRecord> {
        self.hours
            .values()
            .flat_map(|h| h.values())
            .flat_map(|p| p.rows.values())
            .map(Arc::as_ref)
    }

    pub fn get(&self, id: &Hash32) -> Option<&TxRecord> {
        self.hours
            .values()
            .rev()
            .find_map(|h| h.get(&id.0[0])?.rows.get(id))
            .map(Arc::as_ref)
    }

    pub fn contains_key(&self, id: &Hash32) -> bool {
        self.get(id).is_some()
    }

    pub fn get_mut(&mut self, id: &Hash32) -> Option<&mut TxRecord> {
        let hour = self
            .hours
            .values_mut()
            .rev()
            .find(|h| h.get(&id.0[0]).is_some_and(|p| p.rows.contains_key(id)))?;
        Arc::make_mut(Arc::make_mut(hour).get_mut(&id.0[0])?)
            .rows
            .get_mut(id)
            .map(Arc::make_mut)
    }

    pub(crate) fn insert(&mut self, id: Hash32, row: TxRecord) {
        let hour = Arc::make_mut(self.hours.entry(row.time_ms / HOUR_MS).or_default());
        let page = Arc::make_mut(hour.entry(id.0[0]).or_default());
        page.oldest = if page.rows.is_empty() {
            row.time_ms
        } else {
            page.oldest.min(row.time_ms)
        };
        if page.rows.insert(id, Arc::new(row)).is_none() {
            self.len += 1;
        }
    }

    pub(crate) fn prune(&mut self, cutoff: u64) {
        let boundary = cutoff / HOUR_MS;
        while self
            .hours
            .first_key_value()
            .is_some_and(|(&h, _)| h < boundary)
        {
            let (_, hour) = self.hours.pop_first().unwrap();
            self.len -= hour.values().map(|p| p.rows.len()).sum::<usize>();
        }
        let Some(hour) = self.hours.get_mut(&boundary) else {
            return;
        };
        if hour.values().all(|p| p.oldest >= cutoff) {
            return;
        }
        Arc::make_mut(hour).retain(|_, page| {
            if page.oldest >= cutoff {
                return true;
            }
            let p = Arc::make_mut(page);
            let before = p.rows.len();
            p.rows.retain(|_, r| r.time_ms >= cutoff);
            self.len -= before - p.rows.len();
            p.oldest = p.rows.values().map(|r| r.time_ms).min().unwrap_or_default();
            !p.rows.is_empty()
        });
    }
}

impl std::ops::Index<&Hash32> for History {
    type Output = TxRecord;
    fn index(&self, id: &Hash32) -> &TxRecord {
        self.get(id).expect("record missing")
    }
}

impl Serialize for History {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.len))?;
        for r in self.values() {
            map.serialize_entry(&r.txid, r)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for History {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Decode into pages directly instead of building a second full index.
        struct ReadHistory;
        impl<'de> serde::de::Visitor<'de> for ReadHistory {
            type Value = History;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a map of transaction records")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<History, A::Error> {
                let mut history = History::default();
                while let Some((id, row)) = map.next_entry::<Hash32, TxRecord>()? {
                    if id != row.txid {
                        return Err(serde::de::Error::custom("transaction record id mismatch"));
                    }
                    history.insert(id, row);
                }
                Ok(history)
            }
        }
        d.deserialize_map(ReadHistory)
    }
}
