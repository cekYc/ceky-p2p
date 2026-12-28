//! Turning a name chosen by a remote peer into a safe local path.

use std::fs::OpenOptions;
use std::io;
use std::path::{Path, PathBuf};

const MAX_LEN: usize = 200;

/// Device names Windows reserves in every directory.
const RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Reduce a remote file name to a plain name without any path meaning.
/// The rules of all platforms are applied everywhere.
pub fn sanitize(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut clean: String = base
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') { '_' } else { c })
        .collect();
    clean = clean.trim_start_matches('.').trim().to_string();

    // Shorten the stem and keep the extension.
    let (stem, ext) = split_extension(&clean);
    let ext = if ext.len() <= 20 { ext } else { "" };
    let mut end = stem.len().min(MAX_LEN - ext.len());
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    let clean = format!("{}{ext}", &stem[..end]);
    let clean = clean.trim_end_matches(['.', ' ']);

    let device = clean.split('.').next().unwrap_or_default().trim().to_lowercase();
    match clean {
        "" => "file".into(),
        _ if RESERVED.contains(&device.as_str()) => format!("_{clean}"),
        _ => clean.into(),
    }
}

/// Split into stem and extension, with the dot staying on the extension.
fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    }
}

/// Reserve an unused path in `dir` by creating an empty file, adding
/// ` (1)`, ` (2)`… if needed. Never touches an existing file.
pub fn reserve(dir: &Path, name: &str) -> io::Result<PathBuf> {
    let (stem, ext) = split_extension(name);
    for n in 0..10_000 {
        let candidate = match n {
            0 => dir.join(name),
            n => dir.join(format!("{stem} ({n}){ext}")),
        };
        match OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(_) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_names_lose_their_path() {
        for (input, expected) in [
            ("photo.jpg", "photo.jpg"),
            ("tatil fotoğrafı.jpg", "tatil fotoğrafı.jpg"),
            ("../../.ssh/authorized_keys", "authorized_keys"),
            ("/etc/passwd", "passwd"),
            ("..\\..\\Startup\\evil.bat", "evil.bat"),
            ("C:\\x\\y.txt", "y.txt"),
            ("file.txt:stream", "file.txt_stream"),
            (".bashrc", "bashrc"),
            ("..", "file"),
            ("", "file"),
            ("a/", "file"),
            ("nul.txt", "_nul.txt"),
            ("a\u{0}b\n.txt", "ab.txt"),
            ("name. . ", "name"),
        ] {
            assert_eq!(sanitize(input), expected, "{input:?}");
        }
    }

    #[test]
    fn long_names_are_cut_on_a_character_and_keep_the_extension() {
        let clean = sanitize(&format!("{}.jpeg", "ğ".repeat(150)));
        assert!(clean.len() <= MAX_LEN);
        assert!(clean.ends_with("ğ.jpeg"));
    }

    #[test]
    fn existing_files_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "mine").unwrap();
        assert_eq!(reserve(dir.path(), "a.txt").unwrap(), dir.path().join("a (1).txt"));
        assert_eq!(reserve(dir.path(), "a.txt").unwrap(), dir.path().join("a (2).txt"));
        assert_eq!(std::fs::read(dir.path().join("a.txt")).unwrap(), b"mine");
    }
}
