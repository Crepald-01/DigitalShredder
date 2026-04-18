//! Local-only encrypted session log.
//!
//! Each session gets a fresh 256-bit key kept in memory. Log entries are
//! serialized as JSON, encrypted with AES-256-GCM (per-line nonce), and
//! appended to a file inside the OS data dir. The key is never written to
//! disk — when the process exits, the log becomes unreadable. This is the
//! "local-only encrypted session log" guarantee.

use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{AeadCore, Aes256Gcm, Key, Nonce};
use rand::RngCore;
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum LogError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("no data directory available")]
    NoDataDir,
}

#[derive(Serialize)]
struct LogEntry<'a> {
    ts: String,
    kind: &'a str,
    path: &'a str,
    detail: Option<&'a str>,
}

pub struct SessionLogger {
    session_id: String,
    key: Key<Aes256Gcm>,
    file: File,
}

impl SessionLogger {
    pub fn new() -> Result<Self, LogError> {
        let base = dirs::data_local_dir().ok_or(LogError::NoDataDir)?;
        let dir = base.join("DigitalShredder").join("sessions");
        fs::create_dir_all(&dir)?;

        let session_id = random_hex(8);
        let path: PathBuf = dir.join(format!("session-{}.enc", session_id));

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;

        let mut key_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut key_bytes);
        let key = *Key::<Aes256Gcm>::from_slice(&key_bytes);

        Ok(Self {
            session_id,
            key,
            file,
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn write(&mut self, kind: &str, path: &str, detail: Option<&str>) -> Result<(), LogError> {
        let entry = LogEntry {
            ts: now_iso(),
            kind,
            path,
            detail,
        };
        let plain = serde_json::to_vec(&entry)
            .map_err(|e| LogError::Crypto(e.to_string()))?;

        let cipher = Aes256Gcm::new(&self.key);
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = cipher
            .encrypt(&nonce, plain.as_ref())
            .map_err(|e| LogError::Crypto(e.to_string()))?;

        // Line format: hex(nonce) ":" hex(ciphertext) "\n"
        writeln!(
            self.file,
            "{}:{}",
            hex::encode(nonce.as_slice()),
            hex::encode(ct)
        )?;
        self.file.flush()?;
        Ok(())
    }
}

fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn now_iso() -> String {
    // Minimal ISO-8601 timestamp without pulling chrono. Uses UNIX seconds.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{}", secs)
}

// Silence the unused_imports on `Nonce` in stripped builds.
#[allow(dead_code)]
fn _touch_nonce(_n: Nonce<<Aes256Gcm as AeadCore>::NonceSize>) {}
