use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use thiserror::Error;

const APP_BACKUP_VERSION: u8 = 2;
const FILE_BACKUP_VERSION: u8 = 0;

/// Tink AES256-GCM-HKDF streaming header: `[header_len=40][salt:32][nonce_prefix:7]`.
const TINK_HEADER_LEN: usize = 1 + 32 + 7;
/// Every Tink stream has at least one segment, which carries a 16-byte tag.
const TINK_TAG_LEN: usize = 16;
/// Ciphertext segment size for `AES256_GCM_HKDF_1MB`.
const TINK_SEGMENT_SIZE: usize = 1024 * 1024;

/// Specifies the type of a repository file to guide the decryption process.
/// This determines the expected version, associated data, and whether decompression is needed.
#[derive(Debug, Clone, Copy)]
pub enum RepoFileType<'a> {
    /// An app backup snapshot file (`.snapshot`).
    AppSnapshot,
    /// A chunk belonging to an app backup.
    AppChunk,
    /// A file backup snapshot file (`.SeedSnap`).
    FileSnapshot { timestamp: u64 },
    /// A chunk belonging to a file backup.
    FileChunk { chunk_id: &'a [u8] },
}

impl RepoFileType<'_> {
    /// Returns true if the file type is expected to be zstd-compressed after decryption.
    fn is_compressed(&self) -> bool {
        matches!(self, Self::AppSnapshot | Self::AppChunk)
    }

    /// Returns true if the filename should be verified against the SHA256 hash of its content.
    fn needs_filename_verification(&self) -> bool {
        matches!(self, Self::AppSnapshot | Self::AppChunk)
    }
}

/// Why a repository file could not be decrypted.
///
/// The variants record how far decryption got, which tells a damaged file
/// apart from one encrypted with a different key where that is possible.
#[derive(Debug, Error)]
pub enum DecryptError {
    /// The file could not be read from disk.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// The file name is the hash of its content, and they don't match.
    /// The file was altered or damaged after it was written.
    #[error("file content does not match its name (content hash {actual})")]
    HashMismatch { actual: String },

    /// The file structure is invalid in a way a different key cannot cause
    /// (empty, invalid encryption header, too short).
    #[error("{0}")]
    Malformed(String),

    /// The file uses a format version this tool does not support.
    #[error("{0}")]
    UnsupportedVersion(String),

    /// The first encrypted segment failed authentication, so no data could
    /// be decrypted. Either the key is wrong or the start of the file is damaged.
    #[error("decryption failed: wrong key or corrupted data")]
    Authentication,

    /// Decryption failed after earlier segments decrypted successfully.
    /// The key is correct, so the file is damaged.
    #[error("decryption failed partway through")]
    LaterSegment,

    /// Decryption succeeded, but the decrypted content is invalid.
    #[error("decrypted data is invalid: {0}")]
    InvalidPayload(String),
}

/// Decrypts a whole Tink stream into memory.
///
/// Tink only releases plaintext after a segment authenticates, and it
/// reports header and first-segment failures alike on the first read. So an
/// error on the first read means "wrong key or damaged start of file", while
/// an error on a later read means the key is correct and the file is damaged.
fn decrypt_stream(
    aead: &dyn tink_core::StreamingAead,
    data: Vec<u8>,
    offset: usize,
    associated_data: &[u8],
) -> Result<Vec<u8>, DecryptError> {
    let ciphertext = &data[offset..];
    let ciphertext_len = ciphertext.len();
    // Checks a wrong key cannot fail, so failing them proves damage. The
    // length check also catches streams cut off right after the header,
    // which Tink would otherwise accept as empty plaintext.
    if ciphertext_len < TINK_HEADER_LEN + TINK_TAG_LEN {
        return Err(DecryptError::Malformed(
            "file is too short to be encrypted data".to_string(),
        ));
    }
    if ciphertext[0] as usize != TINK_HEADER_LEN {
        return Err(DecryptError::Malformed(
            "invalid encryption header".to_string(),
        ));
    }

    let mut cursor = Cursor::new(data);
    cursor.set_position(offset as u64);
    let mut reader = aead
        .new_decrypting_reader(Box::new(cursor), associated_data)
        .map_err(|_| DecryptError::Authentication)?;

    let mut plaintext = Vec::with_capacity(ciphertext_len);
    let mut buf = vec![0u8; 64 * 1024];
    let mut first_read = true;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                plaintext.extend_from_slice(&buf[..n]);
                first_read = false;
            }
            Err(_) if first_read => return Err(DecryptError::Authentication),
            Err(_) => return Err(DecryptError::LaterSegment),
        }
    }

    // Workaround for tink-streaming-aead 0.3.0 (fixed upstream in tink-go v2.8.0):
    // streams truncated to `m * 1 MiB + 1` bytes end cleanly on the 1-byte
    // lookahead without authenticating a final segment. Tails of 1..16 bytes are
    // impossible in valid streams (a full final segment has tail == 0).
    let tail = ciphertext_len % TINK_SEGMENT_SIZE;
    if ciphertext_len > TINK_SEGMENT_SIZE && (1..TINK_TAG_LEN).contains(&tail) {
        return Err(DecryptError::LaterSegment);
    }

    Ok(plaintext)
}

/// Decrypts, verifies integrity, and decompresses (if compressed) a repository file.
pub fn decrypt_and_decompress(
    path: &Path,
    aead: &dyn tink_core::StreamingAead,
    file_type: RepoFileType,
) -> Result<Vec<u8>, DecryptError> {
    let encrypted_bytes = fs::read(path)?;

    // For app data, the filename (sans extension) is the SHA256 hash of the encrypted content.
    if file_type.needs_filename_verification() {
        let expected = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_lowercase();
        let actual = hex::encode(Sha256::digest(&encrypted_bytes));
        if actual != expected {
            return Err(DecryptError::HashMismatch { actual });
        }
    }

    // The first byte is the version, the rest is ciphertext.
    let version = *encrypted_bytes
        .first()
        .ok_or_else(|| DecryptError::Malformed("file is empty".to_string()))?;

    let unsupported = |kind: &str, supported: u8| {
        DecryptError::UnsupportedVersion(format!(
            "unsupported {kind} version {version}, only version {supported} is supported"
        ))
    };

    // Construct associated data. The structure depends on the file type.
    let associated_data = {
        let mut ad = vec![version];
        match file_type {
            RepoFileType::AppSnapshot | RepoFileType::AppChunk => {
                if version != APP_BACKUP_VERSION {
                    return Err(unsupported("app backup", APP_BACKUP_VERSION));
                }
            }
            RepoFileType::FileSnapshot { timestamp } => {
                if version != FILE_BACKUP_VERSION {
                    return Err(unsupported("file snapshot", FILE_BACKUP_VERSION));
                }
                // Type byte: 0x01 for snapshots, 0x00 for chunks.
                ad.push(0x01);
                ad.extend_from_slice(&timestamp.to_be_bytes());
            }
            RepoFileType::FileChunk { chunk_id } => {
                if version != FILE_BACKUP_VERSION {
                    return Err(unsupported("file chunk", FILE_BACKUP_VERSION));
                }
                ad.push(0x00);
                ad.extend_from_slice(chunk_id);
            }
        }
        ad
    };

    let decrypted = decrypt_stream(aead, encrypted_bytes, 1, &associated_data)?;

    if !file_type.is_compressed() {
        // File data is not compressed.
        return Ok(decrypted);
    }

    // App data is `[compressed_size:4BE][zstd payload][padding]`.
    let (size_bytes, rest) = decrypted.split_first_chunk::<4>().ok_or_else(|| {
        DecryptError::InvalidPayload("could not read compressed payload size".to_string())
    })?;
    let payload_size = u32::from_be_bytes(*size_bytes) as usize;

    if rest.len() < payload_size {
        return Err(DecryptError::InvalidPayload(format!(
            "payload is {} bytes, expected {payload_size}",
            rest.len()
        )));
    }
    let (compressed_payload, padding) = rest.split_at(payload_size);

    // Snapshots have no padding, but blobs/chunks are always padded
    // (Padme algorithm). The padding must be discarded.
    if matches!(file_type, RepoFileType::AppSnapshot) && !padding.is_empty() {
        return Err(DecryptError::InvalidPayload(
            "trailing decrypted data after compressed payload".to_string(),
        ));
    }

    zstd::decode_all(Cursor::new(compressed_payload))
        .map_err(|e| DecryptError::InvalidPayload(format!("zstd decompression failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::crypto::create_streaming_aead;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    const AD: &[u8] = b"associated data";

    fn encrypt(key: [u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let aead = create_streaming_aead(key).unwrap();
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let mut writer = aead
            .new_encrypting_writer(Box::new(SharedBuffer(buffer.clone())), AD)
            .unwrap();
        writer.write_all(plaintext).unwrap();
        writer.close().unwrap();
        drop(writer);
        Arc::try_unwrap(buffer).unwrap().into_inner().unwrap()
    }

    fn decrypt(key: [u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>, DecryptError> {
        let aead = create_streaming_aead(key).unwrap();
        decrypt_stream(&*aead, ciphertext.to_vec(), 0, AD)
    }

    /// Plaintext spanning three 1 MB segments.
    fn large_plaintext() -> Vec<u8> {
        (0..2_500_000u32).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn decrypts_multi_segment_stream() {
        let plaintext = large_plaintext();
        let ciphertext = encrypt([1; 32], &plaintext);
        assert_eq!(decrypt([1; 32], &ciphertext).unwrap(), plaintext);
    }

    #[test]
    fn decrypts_empty_stream() {
        let ciphertext = encrypt([1; 32], b"");
        assert_eq!(decrypt([1; 32], &ciphertext).unwrap(), b"");
    }

    #[test]
    fn wrong_key_is_authentication_error() {
        let ciphertext = encrypt([1; 32], &large_plaintext());
        assert!(matches!(
            decrypt([2; 32], &ciphertext),
            Err(DecryptError::Authentication)
        ));
    }

    #[test]
    fn damage_in_first_segment_is_authentication_error() {
        let mut ciphertext = encrypt([1; 32], &large_plaintext());
        ciphertext[1000] ^= 0xff;
        assert!(matches!(
            decrypt([1; 32], &ciphertext),
            Err(DecryptError::Authentication)
        ));
    }

    #[test]
    fn damage_in_later_segment_is_later_segment_error() {
        let mut ciphertext = encrypt([1; 32], &large_plaintext());
        ciphertext[2_000_000] ^= 0xff;
        assert!(matches!(
            decrypt([1; 32], &ciphertext),
            Err(DecryptError::LaterSegment)
        ));
    }

    #[test]
    fn missing_last_segment_is_later_segment_error() {
        let ciphertext = encrypt([1; 32], &large_plaintext());
        let one_and_a_half_segments = 1_500_000;
        assert!(matches!(
            decrypt([1; 32], &ciphertext[..one_and_a_half_segments]),
            Err(DecryptError::LaterSegment)
        ));
    }

    #[test]
    fn segment_boundary_plus_one_truncation_is_later_segment_error() {
        let ciphertext = encrypt([1; 32], &large_plaintext());
        let truncated = &ciphertext[..TINK_SEGMENT_SIZE + 1];
        assert!(matches!(
            decrypt([1; 32], truncated),
            Err(DecryptError::LaterSegment)
        ));
        assert!(matches!(
            decrypt([2; 32], truncated),
            Err(DecryptError::Authentication)
        ));
        // Truncation at an exact multi-segment boundary must still fail auth.
        assert!(matches!(
            decrypt([1; 32], &ciphertext[..2 * TINK_SEGMENT_SIZE]),
            Err(DecryptError::LaterSegment)
        ));
    }

    #[test]
    fn decrypts_exact_two_segment_boundary_stream() {
        let plaintext_len = (TINK_SEGMENT_SIZE - TINK_HEADER_LEN - TINK_TAG_LEN)
            + (TINK_SEGMENT_SIZE - TINK_TAG_LEN);
        let plaintext: Vec<u8> = (0..plaintext_len).map(|i| (i % 251) as u8).collect();
        let ciphertext = encrypt([1; 32], &plaintext);
        assert_eq!(ciphertext.len(), 2 * TINK_SEGMENT_SIZE);
        assert_eq!(decrypt([1; 32], &ciphertext).unwrap(), plaintext);
    }

    #[test]
    fn invalid_header_length_is_malformed() {
        let mut ciphertext = encrypt([1; 32], b"hello");
        ciphertext[0] ^= 0xff;
        // Rejected before trying the key, so even the right key reports Malformed.
        assert!(matches!(
            decrypt([1; 32], &ciphertext),
            Err(DecryptError::Malformed(_))
        ));
    }

    #[test]
    fn stream_cut_after_header_is_malformed() {
        let ciphertext = encrypt([1; 32], b"hello");
        assert!(matches!(
            decrypt([1; 32], &ciphertext[..TINK_HEADER_LEN]),
            Err(DecryptError::Malformed(_))
        ));
    }
}
