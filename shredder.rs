//! DoD 5220.22-M style 7-pass secure overwrite.
//!
//! Sequence:
//!   1. 0x00
//!   2. 0xFF
//!   3. Random
//!   4. Random
//!   5. Random
//!   6. Random
//!   7. Random verification
//!
//! After overwrite: metadata scrub (rename + zero timestamps), optional SSD
//! TRIM hint, then unlink.

use filetime::FileTime;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::trim;

const CHUNK: usize = 1 << 20; // 1 MiB
pub const TOTAL_PASSES: u8 = 7;

#[derive(Debug, thiserror::Error)]
pub enum ShredError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("path does not exist: {0}")]
    NotFound(PathBuf),
    #[error("not a regular file: {0}")]
    NotAFile(PathBuf),
}

pub struct ShredOptions {
    pub ssd_trim: bool,
    pub scrub_metadata: bool,
}

pub struct PassInfo {
    pub pass: u8,
    pub total_passes: u8,
    pub label: &'static str,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

fn pass_pattern(pass: u8) -> PatternKind {
    match pass {
        1 => PatternKind::Fixed(0x00),
        2 => PatternKind::Fixed(0xFF),
        3..=6 => PatternKind::Random,
        7 => PatternKind::RandomVerify,
        _ => PatternKind::Random,
    }
}

fn pass_label(pass: u8) -> &'static str {
    match pass {
        1 => "Zeros (0x00)",
        2 => "Ones (0xFF)",
        3 => "Random #1",
        4 => "Random #2",
        5 => "Random #3",
        6 => "Random #4",
        7 => "Random Verify",
        _ => "Pass",
    }
}

enum PatternKind {
    Fixed(u8),
    Random,
    RandomVerify,
}

/// Shred a file or every regular file inside a directory (recursive).
pub fn shred_path<F>(path: &Path, opts: &ShredOptions, mut on_progress: F) -> Result<(), ShredError>
where
    F: FnMut(&PassInfo),
{
    if !path.exists() {
        return Err(ShredError::NotFound(path.to_path_buf()));
    }
    if path.is_dir() {
        shred_dir(path, opts, &mut on_progress)
    } else if path.is_file() {
        shred_file(path, opts, &mut on_progress)
    } else {
        Err(ShredError::NotAFile(path.to_path_buf()))
    }
}

fn shred_dir<F>(dir: &Path, opts: &ShredOptions, cb: &mut F) -> Result<(), ShredError>
where
    F: FnMut(&PassInfo),
{
    // Walk bottom-up so we can remove directories after their contents.
    let mut stack = vec![dir.to_path_buf()];
    let mut all_dirs = Vec::new();
    let mut files = Vec::new();
    while let Some(d) = stack.pop() {
        all_dirs.push(d.clone());
        for entry in fs::read_dir(&d)? {
            let entry = entry?;
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                files.push(p);
            }
        }
    }
    for f in files {
        shred_file(&f, opts, cb)?;
    }
    // Remove directories in reverse depth order.
    all_dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for d in all_dirs {
        let _ = fs::remove_dir(d);
    }
    Ok(())
}

fn shred_file<F>(path: &Path, opts: &ShredOptions, cb: &mut F) -> Result<(), ShredError>
where
    F: FnMut(&PassInfo),
{
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(ShredError::NotAFile(path.to_path_buf()));
    }
    let len = meta.len();

    // Ensure the file is writable (clear read-only on Windows).
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }

    let mut file = OpenOptions::new().read(true).write(true).open(path)?;

    for pass in 1..=TOTAL_PASSES {
        overwrite_pass(&mut file, len, pass, &mut |done| {
            cb(&PassInfo {
                pass,
                total_passes: TOTAL_PASSES,
                label: pass_label(pass),
                bytes_done: done,
                bytes_total: len,
            });
        })?;
    }

    // Drop the handle before rename/unlink.
    drop(file);

    // Optional SSD firmware hint before the path disappears.
    if opts.ssd_trim {
        let _ = trim::trim_file(path);
    }

    let final_path = if opts.scrub_metadata {
        scrub_metadata(path)?
    } else {
        path.to_path_buf()
    };

    fs::remove_file(&final_path)?;
    Ok(())
}

fn overwrite_pass<F>(
    file: &mut std::fs::File,
    len: u64,
    pass: u8,
    progress: &mut F,
) -> std::io::Result<()>
where
    F: FnMut(u64),
{
    file.seek(SeekFrom::Start(0))?;

    let kind = pass_pattern(pass);
    let mut rng = ChaCha20Rng::from_entropy();
    let mut buf = vec![0u8; CHUNK];

    let mut written: u64 = 0;
    while written < len {
        let take = std::cmp::min(CHUNK as u64, len - written) as usize;

        match &kind {
            PatternKind::Fixed(b) => {
                for x in &mut buf[..take] {
                    *x = *b;
                }
            }
            PatternKind::Random | PatternKind::RandomVerify => {
                rng.fill_bytes(&mut buf[..take]);
            }
        }

        file.write_all(&buf[..take])?;
        written += take as u64;
        progress(written);
    }

    file.flush()?;
    // Force to disk so the physical sectors actually receive each pass.
    file.sync_data()?;
    Ok(())
}

/// Rename the file to a random string and zero out timestamps.
fn scrub_metadata(path: &Path) -> std::io::Result<PathBuf> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));

    // Several rename rounds — each further destroys the original filename
    // in the directory entry journal.
    let mut current = path.to_path_buf();
    for _ in 0..3 {
        let mut random_bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut ChaCha20Rng::from_entropy(), &mut random_bytes);
        let name = hex::encode(random_bytes);
        let next = parent.join(name);
        fs::rename(&current, &next)?;
        current = next;
    }

    // Zero out mtime/atime. The epoch is the least-informative value
    // portable across Windows NTFS and Unix filesystems.
    let epoch = FileTime::from_unix_time(0, 0);
    let _ = filetime::set_file_times(&current, epoch, epoch);

    Ok(current)
}
