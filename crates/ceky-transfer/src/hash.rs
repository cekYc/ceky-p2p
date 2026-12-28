//! File hash used to verify a transfer: SHA-256 over the SHA-256 of each chunk.
//!
//! Hashing per chunk lets both sides compute it while streaming.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

#[derive(Default)]
pub struct FileHasher(Sha256);

impl FileHasher {
    pub fn add_chunk(&mut self, chunk: &[u8]) {
        self.0.update(Sha256::digest(chunk));
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }

    /// Hash the first `chunks` chunks of a file. Blocking.
    pub fn add_file(&mut self, path: &Path, chunk_size: u32, chunks: u32) -> io::Result<u64> {
        let mut file = File::open(path)?;
        let mut buf = Vec::with_capacity(chunk_size as usize);
        let mut bytes = 0;
        for _ in 0..chunks {
            buf.clear();
            let read = (&mut file).take(u64::from(chunk_size)).read_to_end(&mut buf)?;
            if read == 0 {
                break;
            }
            self.add_chunk(&buf);
            bytes += read as u64;
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_and_file_hash_agree() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data");
        let data: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        std::fs::write(&path, &data).unwrap();

        let mut from_file = FileHasher::default();
        assert_eq!(from_file.add_file(&path, 1000, u32::MAX).unwrap(), 2500);
        let mut streamed = FileHasher::default();
        data.chunks(1000).for_each(|chunk| streamed.add_chunk(chunk));
        assert_eq!(from_file.finish(), streamed.finish());
    }
}
