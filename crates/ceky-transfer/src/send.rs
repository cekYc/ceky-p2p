//! Sending side of a transfer.

use crate::hash::FileHasher;
use crate::manager::{FailReason, Link, Progress, Signal};
use crate::{CHUNK_SIZE, WINDOW};
use ceky_protocol::MessageType;
use ceky_protocol::transfer::{FileChunk, FileOffer, MAX_FILE_NAME_LEN, chunk_count};
use std::io::SeekFrom;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::mpsc;

/// How long the receiver may take to acknowledge a chunk.
const ACK_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) async fn run(
    link: &Link,
    path: &Path,
    mut inbox: mpsc::Receiver<Signal>,
) -> Result<(), FailReason> {
    let offer = prepare_offer(link, path).await?;
    let total = offer.total_chunks();
    link.send(MessageType::FileOffer, offer.encode());

    // The other user may take any time to decide.
    let first = match inbox.recv().await {
        Some(Signal::Accepted { next_chunk }) if next_chunk <= total => next_chunk,
        other => return Err(unexpected(other)),
    };

    let mut file = tokio::fs::File::open(path).await?;
    file.seek(SeekFrom::Start(u64::from(first) * u64::from(CHUNK_SIZE))).await?;
    let mut progress = Progress::new(link.clone(), offer.size);
    let mut acked = first;
    let mut next = first;

    loop {
        while next < total && next - acked < WINDOW {
            let data = read_chunk(&mut file, &offer, next).await?;
            let chunk = FileChunk { id: offer.id, index: next, data: data.into() };
            link.send(MessageType::FileChunk, chunk.encode());
            next += 1;
        }
        let signal = tokio::time::timeout(ACK_TIMEOUT, inbox.recv())
            .await
            .map_err(|_| FailReason::Stalled)?;
        match signal {
            Some(Signal::Acked { next_chunk }) if next_chunk <= next => {
                acked = acked.max(next_chunk);
                progress.update((u64::from(acked) * u64::from(CHUNK_SIZE)).min(offer.size));
            }
            Some(Signal::Completed) if next == total => return Ok(()),
            other => return Err(unexpected(other)),
        }
    }
}

fn unexpected(signal: Option<Signal>) -> FailReason {
    match signal {
        Some(Signal::Stop(reason)) => reason,
        _ => FailReason::Protocol,
    }
}

async fn prepare_offer(link: &Link, path: &Path) -> Result<FileOffer, FailReason> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| name.len() <= MAX_FILE_NAME_LEN)
        .ok_or_else(|| FailReason::Io("the file name is not usable".into()))?;
    let owned = path.to_path_buf();
    let (size, hash) = tokio::task::spawn_blocking(move || {
        let mut hasher = FileHasher::default();
        let size = hasher.add_file(&owned, CHUNK_SIZE, u32::MAX)?;
        Ok::<_, std::io::Error>((size, hasher.finish()))
    })
    .await
    .map_err(|e| FailReason::Io(e.to_string()))??;

    if chunk_count(size, CHUNK_SIZE).is_none() {
        return Err(FailReason::Io("the file is too large".into()));
    }
    Ok(FileOffer { id: link.key.id, name, size, chunk_size: CHUNK_SIZE, hash })
}

async fn read_chunk(
    file: &mut tokio::fs::File,
    offer: &FileOffer,
    index: u32,
) -> Result<Vec<u8>, FailReason> {
    let start = u64::from(index) * u64::from(CHUNK_SIZE);
    let mut data = vec![0; (offer.size - start).min(u64::from(CHUNK_SIZE)) as usize];
    // Fails if the file shrank since it was hashed.
    file.read_exact(&mut data).await?;
    Ok(data)
}
