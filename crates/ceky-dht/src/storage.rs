//! Persistent DHT Storage using redb and dashmap.
//!
//! Provides a two-tier (Hot Cache + Cold DB) storage architecture
//! with asynchronous write-behind for lock-free performance.

// redb errors are large, but they only occur when the disk fails.
#![allow(clippy::result_large_err)]

use crate::DhtError;
use ceky_crypto::PeerId;
use dashmap::DashMap;
use redb::{MultimapTableDefinition, ReadableMultimapTable, ReadableTable, TableDefinition};
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tracing::{debug, error};

/// A stored key-value pair with metadata, adapted for persistence.
#[derive(Debug, Clone)]
pub struct StoredEntry {
    /// The key (typically a content hash).
    pub key: [u8; 32],
    /// The value data.
    pub value: Vec<u8>,
    /// Who stored it originally.
    pub publisher: PeerId,
    /// Absolute expiration time (UNIX epoch seconds).
    pub expires_at: u64,
}

impl StoredEntry {
    /// Create a new stored entry with a given TTL in seconds.
    pub fn new(key: [u8; 32], value: Vec<u8>, publisher: PeerId, ttl_secs: u64) -> Self {
        Self { key, value, publisher, expires_at: unix_time() + ttl_secs }
    }

    /// Check if this entry has expired.
    pub fn is_expired(&self) -> bool {
        self.expires_at <= unix_time()
    }

    /// Custom binary encoding for `redb` storage.
    /// Format: Key(32) | Publisher(32) | ExpiresAt(8) | ValueLen(4) | Value(N)
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32 + 32 + 8 + 4 + self.value.len());
        buf.extend_from_slice(&self.key);
        buf.extend_from_slice(self.publisher.as_bytes());
        buf.extend_from_slice(&self.expires_at.to_be_bytes());
        buf.extend_from_slice(&(self.value.len() as u32).to_be_bytes());
        buf.extend_from_slice(&self.value);
        buf
    }

    /// Custom binary decoding.
    pub fn decode(payload: &[u8]) -> Result<Self, DhtError> {
        if payload.len() < 76 {
            return Err(DhtError::InvalidKey {
                reason: "payload too short for stored entry".into(),
            });
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&payload[0..32]);

        let mut pub_bytes = [0u8; 32];
        pub_bytes.copy_from_slice(&payload[32..64]);
        let publisher = PeerId::from_bytes(pub_bytes);

        let expires_at = u64::from_be_bytes(payload[64..72].try_into().unwrap());
        let val_len = u32::from_be_bytes(payload[72..76].try_into().unwrap()) as usize;

        if payload.len() < 76 + val_len {
            return Err(DhtError::InvalidKey { reason: "payload too short for value".into() });
        }

        let value = payload[76..76 + val_len].to_vec();
        Ok(Self { key, value, publisher, expires_at })
    }
}

// --- redb Table Definitions ---
const DHT_DATA: TableDefinition<[u8; 32], &[u8]> = TableDefinition::new("dht_data");
const EXPIRE_INDEX: MultimapTableDefinition<u64, [u8; 32]> =
    MultimapTableDefinition::new("expire_index");

/// How long writes are collected before they are committed together.
const BATCH_DELAY: Duration = Duration::from_millis(500);
const MAX_BATCH: usize = 100;
const EVICTION_INTERVAL: Duration = Duration::from_secs(300);

/// Persistent key-value storage for a DHT node.
///
/// Reads are served from memory when possible. Writes go to memory at once
/// and to disk in batches.
///
/// Not used by `ceky-node` yet, which only routes by PeerId.
pub struct PersistentStore {
    hot_cache: Arc<DashMap<[u8; 32], StoredEntry>>,
    db: Arc<redb::Database>,
    write_tx: mpsc::UnboundedSender<StoredEntry>,
}

impl PersistentStore {
    /// Open or create the store at the given path.
    /// Must be called within a tokio runtime.
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self, DhtError> {
        let db = Arc::new(open(path.as_ref()).map_err(store_failed)?);
        let hot_cache = Arc::new(DashMap::new());
        let (write_tx, write_rx) = mpsc::unbounded_channel();
        tokio::spawn(write_batches(db.clone(), write_rx));
        tokio::spawn(evict_periodically(Arc::downgrade(&db), hot_cache.clone()));
        Ok(Self { hot_cache, db, write_tx })
    }

    /// Store a value, replacing an earlier one with the same key.
    pub fn put(&self, entry: StoredEntry) -> Result<(), DhtError> {
        self.hot_cache.insert(entry.key, entry.clone());
        self.write_tx.send(entry).map_err(store_failed)
    }

    /// Retrieve a value that has not expired.
    pub fn get(&self, key: &[u8; 32]) -> Option<StoredEntry> {
        if let Some(entry) = self.hot_cache.get(key) {
            return (!entry.is_expired()).then(|| entry.clone());
        }
        let entry = match read(&self.db, key) {
            Ok(entry) => entry?,
            Err(e) => {
                error!(error = %e, "cannot read from the DHT store");
                return None;
            }
        };
        if entry.is_expired() {
            return None;
        }
        self.hot_cache.insert(*key, entry.clone());
        Some(entry)
    }

    /// Number of entries held in memory.
    pub fn cached(&self) -> usize {
        self.hot_cache.len()
    }
}

fn store_failed(e: impl std::fmt::Display) -> DhtError {
    DhtError::StoreFailed { reason: e.to_string() }
}

fn open(path: &Path) -> Result<redb::Database, redb::Error> {
    let db = redb::Database::create(path)?;
    let txn = db.begin_write()?;
    txn.open_table(DHT_DATA)?;
    txn.open_multimap_table(EXPIRE_INDEX)?;
    txn.commit()?;
    Ok(db)
}

fn read(db: &redb::Database, key: &[u8; 32]) -> Result<Option<StoredEntry>, redb::Error> {
    let table = db.begin_read()?.open_table(DHT_DATA)?;
    let value = table.get(key)?;
    Ok(value.and_then(|value| StoredEntry::decode(value.value()).ok()))
}

fn write(db: &redb::Database, entries: &[StoredEntry]) -> Result<(), redb::Error> {
    let txn = db.begin_write()?;
    {
        let mut data = txn.open_table(DHT_DATA)?;
        let mut index = txn.open_multimap_table(EXPIRE_INDEX)?;
        for entry in entries {
            data.insert(entry.key, entry.encode().as_slice())?;
            index.insert(entry.expires_at, entry.key)?;
        }
    }
    txn.commit()?;
    Ok(())
}

/// Delete expired entries and return their keys.
fn evict(db: &redb::Database, now: u64) -> Result<Vec<[u8; 32]>, redb::Error> {
    let txn = db.begin_write()?;
    let mut evicted = Vec::new();
    {
        let mut data = txn.open_table(DHT_DATA)?;
        let mut index = txn.open_multimap_table(EXPIRE_INDEX)?;
        let mut due = Vec::new();
        for item in index.range(..=now)? {
            let (time, keys) = item?;
            for key in keys {
                due.push((time.value(), key?.value()));
            }
        }
        for (time, key) in due {
            index.remove(time, key)?;
            // The entry may have been stored again with a later expiration.
            let expired = data
                .get(key)?
                .and_then(|value| StoredEntry::decode(value.value()).ok())
                .is_none_or(|entry| entry.expires_at <= now);
            if expired {
                data.remove(key)?;
                evicted.push(key);
            }
        }
    }
    txn.commit()?;
    Ok(evicted)
}

async fn write_batches(db: Arc<redb::Database>, mut entries: mpsc::UnboundedReceiver<StoredEntry>) {
    while let Some(first) = entries.recv().await {
        let mut batch = vec![first];
        let fill = async {
            while batch.len() < MAX_BATCH {
                match entries.recv().await {
                    Some(entry) => batch.push(entry),
                    None => break,
                }
            }
        };
        let _ = tokio::time::timeout(BATCH_DELAY, fill).await;
        let db = db.clone();
        match tokio::task::spawn_blocking(move || write(&db, &batch)).await {
            Ok(Ok(())) => debug!("committed DHT entries"),
            Ok(Err(e)) => error!(error = %e, "cannot write DHT entries"),
            Err(e) => error!(error = %e, "DHT writer failed"),
        }
    }
}

/// Runs until the store has been dropped.
async fn evict_periodically(db: Weak<redb::Database>, cache: Arc<DashMap<[u8; 32], StoredEntry>>) {
    let mut interval = tokio::time::interval(EVICTION_INTERVAL);
    loop {
        interval.tick().await;
        let Some(db) = db.upgrade() else { return };
        cache.retain(|_, entry| !entry.is_expired());
        match tokio::task::spawn_blocking(move || evict(&db, unix_time())).await {
            Ok(Ok(evicted)) => debug!(count = evicted.len(), "evicted expired DHT entries"),
            Ok(Err(e)) => error!(error = %e, "cannot evict DHT entries"),
            Err(e) => error!(error = %e, "DHT eviction failed"),
        }
    }
}

fn unix_time() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    fn make_peer_id(byte: u8) -> PeerId {
        let mut bytes = [0u8; 32];
        bytes[0] = byte;
        PeerId::from_bytes(bytes)
    }

    #[test]
    fn serialization_roundtrip() {
        let key = [0x42; 32];
        let publisher = make_peer_id(0x01);
        let value = b"hello distributed world".to_vec();

        let entry = StoredEntry::new(key, value.clone(), publisher, 3600);
        let encoded = entry.encode();

        let decoded = StoredEntry::decode(&encoded).expect("should decode");
        assert_eq!(decoded.key, key);
        assert_eq!(decoded.value, value);
        assert_eq!(decoded.publisher.as_bytes(), publisher.as_bytes());
        assert_eq!(decoded.expires_at, entry.expires_at);
    }

    #[tokio::test]
    async fn persistent_store_put_get() {
        let temp_file = NamedTempFile::new().unwrap();
        let store = PersistentStore::new(temp_file.path()).unwrap();

        let key = [0x99; 32];
        let entry = StoredEntry::new(key, b"persistent data".to_vec(), make_peer_id(2), 3600);

        store.put(entry.clone()).unwrap();

        // Should be in hot cache immediately
        let retrieved = store.get(&key).expect("should find in cache");
        assert_eq!(retrieved.value, b"persistent data");

        // Wait for batch writer to write to DB
        tokio::time::sleep(tokio::time::Duration::from_millis(600)).await;

        // Clear hot cache to force disk read
        store.hot_cache.clear();
        assert_eq!(store.cached(), 0);

        // Retrieve again, this time from DB
        let retrieved_db = store.get(&key).expect("should find in db");
        assert_eq!(retrieved_db.value, b"persistent data");

        // Cache should be populated again
        assert_eq!(store.cached(), 1);
    }

    #[test]
    fn refreshed_entries_survive_eviction() {
        let file = NamedTempFile::new().unwrap();
        let db = open(file.path()).unwrap();
        let entry = |key: u8, expires_at| StoredEntry {
            key: [key; 32],
            value: vec![key],
            publisher: make_peer_id(1),
            expires_at,
        };
        write(&db, &[entry(1, 100), entry(2, 100)]).unwrap();
        write(&db, &[entry(2, 500)]).unwrap();

        assert_eq!(evict(&db, 200).unwrap(), [[1; 32]]);
        assert!(read(&db, &[1; 32]).unwrap().is_none());
        assert_eq!(read(&db, &[2; 32]).unwrap().unwrap().expires_at, 500);
        assert_eq!(evict(&db, 600).unwrap(), [[2; 32]]);
    }
}
