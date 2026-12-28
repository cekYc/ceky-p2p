//! Receiving side of a transfer.

use crate::hash::FileHasher;
use crate::manager::{FailReason, Link, Progress, Signal};
use crate::{WINDOW, file_name};
use ceky_protocol::MessageType;
use ceky_protocol::transfer::{FileOffer, FileProgress, FileRef};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// How long the sender may go without delivering a chunk.
const CHUNK_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) async fn run(
    link: &Link,
    dir: &Path,
    offer: &FileOffer,
    mut inbox: mpsc::Receiver<Signal>,
) -> Result<PathBuf, FailReason> {
    tokio::fs::create_dir_all(dir).await?;
    let part = part_path(dir, offer);
    let (mut file, mut hasher, mut next) = open_part(&part, offer).await?;

    let total = offer.total_chunks();
    let mut progress = Progress::new(link.clone(), offer.size);
    let position = |next: u32| FileProgress { id: offer.id, next_chunk: next }.encode();
    link.send(MessageType::FileAccept, position(next));

    // Chunks can overtake each other while the connection to the peer moves
    // from a relay to a direct path. The window limits how many may wait here.
    let mut early = BTreeMap::new();

    while next < total {
        let signal = tokio::time::timeout(CHUNK_TIMEOUT, inbox.recv())
            .await
            .map_err(|_| FailReason::Stalled)?;
        let chunk = match signal {
            Some(Signal::Chunk(chunk)) => chunk,
            Some(Signal::Stop(reason)) => return Err(reason),
            _ => return Err(FailReason::Protocol),
        };
        let start = u64::from(chunk.index) * u64::from(offer.chunk_size);
        let expected_len = offer.size.saturating_sub(start).min(u64::from(offer.chunk_size));
        let in_window = (next..total.min(next.saturating_add(WINDOW))).contains(&chunk.index);
        if !in_window || chunk.data.len() as u64 != expected_len {
            return Err(FailReason::Protocol);
        }
        early.insert(chunk.index, chunk.data);

        while let Some(data) = early.remove(&next) {
            file.write_all(&data).await?;
            hasher.add_chunk(&data);
            next += 1;
        }
        link.send(MessageType::FileChunkAck, position(next));
        progress.update((u64::from(next) * u64::from(offer.chunk_size)).min(offer.size));
    }

    file.sync_all().await?;
    drop(file);
    if hasher.finish() != offer.hash {
        tokio::fs::remove_file(&part).await?;
        return Err(FailReason::Corrupted);
    }

    let target = file_name::reserve(dir, &file_name::sanitize(&offer.name))?;
    tokio::fs::rename(&part, &target).await?;
    link.send(MessageType::FileComplete, FileRef { id: offer.id }.encode());
    Ok(target)
}

/// Partial data is stored under the content hash, so a later offer of the
/// same file finds it again whatever its name.
fn part_path(dir: &Path, offer: &FileOffer) -> PathBuf {
    let hash: String = offer.hash[..16].iter().map(|byte| format!("{byte:02x}")).collect();
    dir.join(format!(".{hash}.part"))
}

/// Open the partial file, keeping the complete chunks of an earlier attempt.
/// Returns the file, the hash state and the first missing chunk.
async fn open_part(part: &Path, offer: &FileOffer) -> Result<(File, FileHasher, u32), FailReason> {
    let mut file = OpenOptions::new().write(true).create(true).truncate(false).open(part).await?;
    let chunk_size = u64::from(offer.chunk_size);
    let complete = file.metadata().await?.len().min(offer.size) / chunk_size;
    let next = complete as u32; // bounded by total_chunks()

    let path = part.to_path_buf();
    let chunk_size_u32 = offer.chunk_size;
    let hasher = tokio::task::spawn_blocking(move || {
        let mut hasher = FileHasher::default();
        hasher.add_file(&path, chunk_size_u32, next)?;
        Ok::<_, std::io::Error>(hasher)
    })
    .await
    .map_err(|e| FailReason::Io(e.to_string()))??;

    let offset = complete * chunk_size;
    file.set_len(offset).await?;
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    Ok((file, hasher, next))
}
