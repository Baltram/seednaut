//! Shared helpers for the end-to-end CLI tests.
//!
//! Builds small, fully encrypted Seedvault backups on disk (one v2 app repo and
//! one v0 file repo) and runs the compiled `seednaut` binary against them.
//!
//! The on-disk format is written by this module independently of the crate's
//! own reading code (key derivation, AEAD framing, chunk IDs, blob IDs), so a
//! regression on the reading side shows up as a test failure instead of being
//! mirrored by the fixture.

// Each integration test binary compiles this module separately and uses only
// part of it.
#![allow(dead_code)]

use bip39::{Language, Mnemonic};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use prost::Message;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tink_core::StreamingAead;

pub mod pb {
    pub mod seedvault {
        #![allow(clippy::all)]
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/proto/generated/com.stevesoltys.seedvault.proto.rs"
        ));
    }
    pub mod calyxos {
        #![allow(clippy::all)]
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/proto/generated/org.calyxos.backup.storage.backup.rs"
        ));
    }
}

use pb::calyxos::{BackupDocumentFile, BackupMediaFile, BackupSnapshot};
use pb::seedvault::Snapshot as AppSnapshot;
use pb::seedvault::snapshot::{Apk, App, BackupType, Blob as AppBlob, Split};

/// The mnemonic the standard fixture is encrypted with.
pub const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// A second valid mnemonic, e.g. for "wrong mnemonic" or multi-device tests.
pub const OTHER_MNEMONIC: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";

const APP_BACKUP_VERSION: u8 = 2;
const FILE_BACKUP_VERSION: u8 = 0;

// ── Keys and encryption ─────────────────────────────────────────────────────

pub struct Keys {
    pub app_stream_key: [u8; 32],
    pub file_stream_key: [u8; 32],
    pub chunk_id_key: [u8; 32],
}

impl Keys {
    /// Derives the keys the way Seedvault does: BIP39 seed with an empty
    /// passphrase, main key = seed bytes 32..64, then HKDF-Expand per key.
    pub fn from_mnemonic(phrase: &str) -> Self {
        let mnemonic = Mnemonic::parse_in(Language::English, phrase).unwrap();
        let seed = mnemonic.to_seed("");
        let hk = Hkdf::<Sha256>::from_prk(&seed[32..64]).unwrap();
        let expand = |info: &[u8]| {
            let mut okm = [0u8; 32];
            hk.expand(info, &mut okm).unwrap();
            okm
        };
        Self {
            app_stream_key: expand(b"app backup stream key"),
            file_stream_key: expand(b"stream key"),
            chunk_id_key: expand(b"Chunk ID calculation"),
        }
    }
}

/// Builds a Tink AES256-GCM-HKDF (1 MB segments) streaming AEAD from a raw key.
fn streaming_aead(key: [u8; 32]) -> Box<dyn StreamingAead> {
    tink_streaming_aead::init();
    let template = tink_streaming_aead::aes256_gcm_hkdf_1mb_key_template();
    let format = tink_proto::AesGcmHkdfStreamingKeyFormat::decode(template.value.as_ref()).unwrap();
    let key_proto = tink_proto::AesGcmHkdfStreamingKey {
        version: format.version,
        params: format.params,
        key_value: key.to_vec(),
    };
    let keyset = tink_proto::Keyset {
        primary_key_id: 1,
        key: vec![tink_proto::keyset::Key {
            key_data: Some(tink_proto::KeyData {
                type_url: template.type_url.clone(),
                value: key_proto.encode_to_vec(),
                key_material_type: tink_proto::key_data::KeyMaterialType::Symmetric as i32,
            }),
            status: tink_proto::KeyStatusType::Enabled as i32,
            key_id: 1,
            output_prefix_type: tink_proto::OutputPrefixType::Raw as i32,
        }],
    };
    let handle = tink_core::keyset::insecure::new_handle(keyset).unwrap();
    tink_streaming_aead::new(&handle).unwrap()
}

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

/// Returns `[version][AEAD(plaintext, ad)]`, the framing of every repo file.
fn encrypt(aead: &dyn StreamingAead, version: u8, ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let buffer = Arc::new(Mutex::new(vec![version]));
    let mut writer = aead
        .new_encrypting_writer(Box::new(SharedBuffer(buffer.clone())), ad)
        .unwrap();
    writer.write_all(plaintext).unwrap();
    writer.close().unwrap();
    drop(writer);
    Arc::try_unwrap(buffer).unwrap().into_inner().unwrap()
}

/// Plaintext bytes in the first segment of a Tink stream (1 MB segments,
/// minus the 40-byte header and the 16-byte tag).
pub const FIRST_SEGMENT_PLAINTEXT: usize = 1024 * 1024 - 40 - 16;

/// Padmé padding as used by Seedvault: rounds `len` up so that only the
/// top bits of its binary representation are significant.
pub fn padme(len: usize) -> usize {
    if len < 2 {
        return len;
    }
    let e = len.ilog2();
    let s = e.ilog2() + 1;
    let mask = (1usize << (e - s)) - 1;
    (len + mask) & !mask
}

/// Deterministic, incompressible bytes (xorshift64).
pub fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// App repo plaintext: `[compressed_size:4BE][zstd payload][padding]`.
/// Like Seedvault, chunks are padded to the Padmé length of the compressed
/// payload with random bytes; snapshots are not padded.
fn app_plaintext(data: &[u8], pad: bool) -> Vec<u8> {
    let compressed = zstd::encode_all(data, 0).unwrap();
    let mut out = (compressed.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&compressed);
    if pad {
        let padding = padme(compressed.len()) - compressed.len();
        out.extend(pseudo_random_bytes(padding, compressed.len() as u64));
    }
    out
}

// ── App repo (v2) ───────────────────────────────────────────────────────────

/// Writes app chunks (blobs) and an app snapshot into a `<64 hex>` repo dir.
pub struct AppRepoWriter {
    pub dir: PathBuf,
    aead: Box<dyn StreamingAead>,
    blobs: HashMap<String, AppBlob>,
}

impl AppRepoWriter {
    pub fn new(root: &Path, repo_id: &str, keys: &Keys) -> Self {
        assert_eq!(repo_id.len(), 64);
        let dir = root.join(repo_id);
        fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            aead: streaming_aead(keys.app_stream_key),
            blobs: HashMap::new(),
        }
    }

    /// Stores `data` as one chunk and returns `(chunk_id, blob_path)`.
    /// The chunk ID is SHA-256 of the plaintext, the blob ID SHA-256 of the
    /// file content. Storing the same data twice reuses the existing blob.
    pub fn add_chunk(&mut self, data: &[u8]) -> (Vec<u8>, PathBuf) {
        let chunk_id = Sha256::digest(data).to_vec();
        let chunk_hex = hex::encode(&chunk_id);
        if let Some(blob) = self.blobs.get(&chunk_hex) {
            let blob_hex = hex::encode(&blob.id);
            return (chunk_id, self.dir.join(&blob_hex[..2]).join(blob_hex));
        }
        let ciphertext = encrypt(
            &*self.aead,
            APP_BACKUP_VERSION,
            &[APP_BACKUP_VERSION],
            &app_plaintext(data, true),
        );
        let blob_id = Sha256::digest(&ciphertext).to_vec();
        let blob_hex = hex::encode(&blob_id);
        let path = self.dir.join(&blob_hex[..2]).join(&blob_hex);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &ciphertext).unwrap();
        self.blobs.insert(
            chunk_hex,
            AppBlob {
                id: blob_id,
                length: ciphertext.len() as u32,
                uncompressed_length: data.len() as u32,
            },
        );
        (chunk_id, path)
    }

    /// References an existing blob file for `data`, as Seedvault does for
    /// chunks that are unchanged since an earlier snapshot. Returns the chunk ID.
    pub fn reuse_blob(&mut self, data: &[u8], blob_path: &Path) -> Vec<u8> {
        let chunk_id = Sha256::digest(data).to_vec();
        let blob_hex = blob_path.file_name().unwrap().to_str().unwrap();
        self.blobs.insert(
            hex::encode(&chunk_id),
            AppBlob {
                id: hex::decode(blob_hex).unwrap(),
                length: fs::metadata(blob_path).unwrap().len() as u32,
                uncompressed_length: data.len() as u32,
            },
        );
        chunk_id
    }

    /// Encrypts and writes the snapshot (with the blob map filled in) and
    /// returns its path, `<sha256 of file>.snapshot`.
    pub fn write_snapshot(&self, mut snapshot: AppSnapshot) -> PathBuf {
        snapshot.blobs = self.blobs.clone();
        let ciphertext = encrypt(
            &*self.aead,
            APP_BACKUP_VERSION,
            &[APP_BACKUP_VERSION],
            &app_plaintext(&snapshot.encode_to_vec(), false),
        );
        let name = format!("{}.snapshot", hex::encode(Sha256::digest(&ciphertext)));
        let path = self.dir.join(name);
        fs::write(&path, ciphertext).unwrap();
        path
    }
}

// ── File repo (v0) ──────────────────────────────────────────────────────────

/// Writes file chunks and a file snapshot into a `<16 hex>.sv` repo dir.
pub struct FileRepoWriter {
    pub dir: PathBuf,
    aead: Box<dyn StreamingAead>,
    chunk_id_key: [u8; 32],
}

impl FileRepoWriter {
    pub fn new(root: &Path, repo_id: &str, keys: &Keys) -> Self {
        assert_eq!(repo_id.len(), 16);
        let dir = root.join(format!("{repo_id}.sv"));
        fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            aead: streaming_aead(keys.file_stream_key),
            chunk_id_key: keys.chunk_id_key,
        }
    }

    /// Stores `data` as one chunk and returns `(chunk_id_hex, chunk_path)`.
    /// The chunk ID is HMAC-SHA256 of the plaintext with the chunk ID key.
    pub fn add_chunk(&self, data: &[u8]) -> (String, PathBuf) {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.chunk_id_key).unwrap();
        mac.update(data);
        let chunk_id = mac.finalize().into_bytes().to_vec();
        let chunk_hex = hex::encode(&chunk_id);

        let mut ad = vec![FILE_BACKUP_VERSION, 0x00];
        ad.extend_from_slice(&chunk_id);
        let ciphertext = encrypt(&*self.aead, FILE_BACKUP_VERSION, &ad, data);

        let path = self.dir.join(&chunk_hex[..2]).join(&chunk_hex);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, ciphertext).unwrap();
        (chunk_hex, path)
    }

    /// Encrypts and writes the snapshot as `<time_start>.SeedSnap`.
    pub fn write_snapshot(&self, snapshot: &BackupSnapshot) -> PathBuf {
        self.write_snapshot_bytes(snapshot.time_start as u64, &snapshot.encode_to_vec())
    }

    /// Encrypts arbitrary bytes as the snapshot `<timestamp>.SeedSnap`.
    pub fn write_snapshot_bytes(&self, timestamp: u64, plaintext: &[u8]) -> PathBuf {
        let mut ad = vec![FILE_BACKUP_VERSION, 0x01];
        ad.extend_from_slice(&timestamp.to_be_bytes());
        let ciphertext = encrypt(&*self.aead, FILE_BACKUP_VERSION, &ad, plaintext);
        let path = self.dir.join(format!("{timestamp}.SeedSnap"));
        fs::write(&path, ciphertext).unwrap();
        path
    }
}

// ── Standard fixture ────────────────────────────────────────────────────────

pub const APP_REPO_ID: &str = "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";
pub const FILE_REPO_ID: &str = "f0f0f0f0f0f0f0f0";

/// App snapshot timestamp (newest, so it gets index 1).
pub const APP_SNAPSHOT_TIME: u64 = 1_700_000_000_000;
/// File snapshot timestamp (older, so it gets index 2).
pub const FILE_SNAPSHOT_TIME: i64 = 1_600_000_000_000;

pub const KV_PACKAGE: &str = "org.example.kv";
pub const FULL_PACKAGE: &str = "org.example.full";

/// Key/value rows stored in the K/V package's database.
pub const KV_ROWS: &[(&str, &[u8])] = &[("greeting", b"hello"), ("binary", &[0, 159, 146, 150])];

/// Regular files inside the full backup tar, relative to `apps/<package>/`.
pub const FULL_TAR_FILES: &[(&str, &[u8])] = &[
    ("f/hello.txt", b"Hello from a full backup\n"),
    ("db/settings.db", b"not really a database"),
];

pub const SHARED_APK: &[u8] = b"APK content shared by both packages";
pub const FULL_SPLIT_APK: &[u8] = b"config split APK of the full package";
pub const ICON_DATA: &[u8] = b"icon bundle";

pub struct ExpectedFile {
    pub relative_path: &'static str,
    pub content: Vec<u8>,
    /// Milliseconds since epoch.
    pub last_modified: i64,
}

/// Chunk files of the standard fixture, by role, so tests can delete or
/// corrupt a specific one.
pub struct ChunkPaths {
    pub kv_db: PathBuf,
    pub full_tar_part1: PathBuf,
    pub full_tar_part2: PathBuf,
    pub shared_apk: PathBuf,
    pub full_split_apk: PathBuf,
    pub icon: PathBuf,
    pub media_part1: PathBuf,
    pub media_part2: PathBuf,
    pub document: PathBuf,
    pub zip: PathBuf,
}

pub struct Fixture {
    /// Keeps the backup alive for the duration of the test.
    pub temp: TempDir,
    /// The backup root (what users pass as `<PATH>`).
    pub root: PathBuf,
    pub app_snapshot: PathBuf,
    pub file_snapshot: PathBuf,
    pub chunks: ChunkPaths,
    pub kv_db: Vec<u8>,
    pub full_tar: Vec<u8>,
    pub files: Vec<ExpectedFile>,
}

impl Fixture {
    /// One app snapshot and one file snapshot, both encrypted with `MNEMONIC`.
    ///
    /// App snapshot (index 1):
    /// - `org.example.kv`: K/V backup (SQLite DB, one chunk) + base APK
    /// - `org.example.full`: full backup (tar, two chunks) + base APK + split
    /// - the base APK chunk is shared by both packages
    /// - one icon chunk
    ///
    /// File snapshot (index 2):
    /// - a media file split over two chunks
    /// - a document file in a single chunk
    /// - two small documents stored in one zip chunk (zip_index 1 and 2)
    pub fn standard() -> Self {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join(".SeedVaultAndroidBackup");
        let keys = Keys::from_mnemonic(MNEMONIC);

        // App repo
        let mut app = AppRepoWriter::new(&root, APP_REPO_ID, &keys);

        let kv_db = build_kv_db(KV_ROWS);
        let (kv_chunk, kv_db_path) = app.add_chunk(&kv_db);

        let full_tar = build_full_tar(FULL_PACKAGE, FULL_TAR_FILES);
        let (tar_head, tar_tail) = full_tar.split_at(full_tar.len() / 2);
        let (tar1, full_tar_part1) = app.add_chunk(tar_head);
        let (tar2, full_tar_part2) = app.add_chunk(tar_tail);

        let (shared_apk_chunk, shared_apk) = app.add_chunk(SHARED_APK);
        let (split_chunk, full_split_apk) = app.add_chunk(FULL_SPLIT_APK);
        let (icon_chunk, icon) = app.add_chunk(ICON_DATA);

        let base_split = Split {
            name: "org.calyxos.seedvault.BASE_SPLIT".into(),
            chunk_ids: vec![shared_apk_chunk.clone()],
        };
        let mut apps = HashMap::new();
        apps.insert(
            KV_PACKAGE.to_string(),
            App {
                time: APP_SNAPSHOT_TIME,
                r#type: BackupType::Kv as i32,
                name: "KV Example".into(),
                chunk_ids: vec![kv_chunk],
                apk: Some(Apk {
                    version_code: 1,
                    splits: vec![base_split.clone()],
                    ..Default::default()
                }),
                size: kv_db.len() as u64,
                ..Default::default()
            },
        );
        apps.insert(
            FULL_PACKAGE.to_string(),
            App {
                time: APP_SNAPSHOT_TIME,
                r#type: BackupType::Full as i32,
                name: "Full Example".into(),
                chunk_ids: vec![tar1, tar2],
                apk: Some(Apk {
                    version_code: 2,
                    splits: vec![
                        base_split,
                        Split {
                            name: "config.en".into(),
                            chunk_ids: vec![split_chunk],
                        },
                    ],
                    ..Default::default()
                }),
                size: full_tar.len() as u64,
                ..Default::default()
            },
        );
        let app_snapshot = app.write_snapshot(AppSnapshot {
            version: 2,
            token: APP_SNAPSHOT_TIME,
            name: "Test Phone".into(),
            user: "user".into(),
            android_id: "0123456789abcdef".into(),
            sdk_int: 35,
            apps,
            icon_chunk_ids: vec![icon_chunk],
            ..Default::default()
        });

        // File repo
        let files_repo = FileRepoWriter::new(&root, FILE_REPO_ID, &keys);

        let media_part_a = b"JPEG part one|".to_vec();
        let media_part_b = b"JPEG part two".to_vec();
        let (media1, media_part1) = files_repo.add_chunk(&media_part_a);
        let (media2, media_part2) = files_repo.add_chunk(&media_part_b);

        let doc_content = b"Some notes\n".to_vec();
        let (doc_chunk, document) = files_repo.add_chunk(&doc_content);

        let small_a = b"small file A".to_vec();
        let small_b = b"small file B".to_vec();
        let zip_bytes = build_zip(&[("1", &small_a), ("2", &small_b)]);
        let (zip_chunk, zip) = files_repo.add_chunk(&zip_bytes);

        let media_mtime = 1_590_000_000_000;
        let doc_mtime = 1_590_000_100_000;
        let small_a_mtime = 1_590_000_200_000;
        let small_b_mtime = 1_590_000_300_000;

        let mut media_content = media_part_a.clone();
        media_content.extend_from_slice(&media_part_b);

        let file_snapshot = files_repo.write_snapshot(&BackupSnapshot {
            version: 0,
            name: "Test Phone".into(),
            media_files: vec![BackupMediaFile {
                name: "IMG_0001.jpg".into(),
                path: "DCIM/Camera".into(),
                last_modified: media_mtime,
                size: media_content.len() as i64,
                chunk_ids: vec![media1, media2],
                ..Default::default()
            }],
            document_files: vec![
                BackupDocumentFile {
                    name: "notes.txt".into(),
                    path: "Documents".into(),
                    last_modified: doc_mtime,
                    size: doc_content.len() as i64,
                    chunk_ids: vec![doc_chunk],
                    ..Default::default()
                },
                BackupDocumentFile {
                    name: "small_a.txt".into(),
                    path: "Documents".into(),
                    last_modified: small_a_mtime,
                    size: small_a.len() as i64,
                    chunk_ids: vec![zip_chunk.clone()],
                    zip_index: 1,
                    ..Default::default()
                },
                BackupDocumentFile {
                    name: "small_b.txt".into(),
                    path: "Download".into(),
                    last_modified: small_b_mtime,
                    size: small_b.len() as i64,
                    chunk_ids: vec![zip_chunk],
                    zip_index: 2,
                    ..Default::default()
                },
            ],
            size: 0,
            time_start: FILE_SNAPSHOT_TIME,
            time_end: FILE_SNAPSHOT_TIME + 1000,
        });

        let files = vec![
            ExpectedFile {
                relative_path: "DCIM/Camera/IMG_0001.jpg",
                content: media_content,
                last_modified: media_mtime,
            },
            ExpectedFile {
                relative_path: "Documents/notes.txt",
                content: doc_content,
                last_modified: doc_mtime,
            },
            ExpectedFile {
                relative_path: "Documents/small_a.txt",
                content: small_a,
                last_modified: small_a_mtime,
            },
            ExpectedFile {
                relative_path: "Download/small_b.txt",
                content: small_b,
                last_modified: small_b_mtime,
            },
        ];

        Self {
            temp,
            root,
            app_snapshot,
            file_snapshot,
            chunks: ChunkPaths {
                kv_db: kv_db_path,
                full_tar_part1,
                full_tar_part2,
                shared_apk,
                full_split_apk,
                icon,
                media_part1,
                media_part2,
                document,
                zip,
            },
            kv_db,
            full_tar,
            files,
        }
    }

    /// A fresh, empty output directory inside the fixture's temp dir.
    pub fn out_dir(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }
}

/// Writes an app snapshot without packages into its own repo, e.g. to
/// simulate another device's backup in the same folder.
pub fn write_minimal_app_snapshot(
    root: &Path,
    repo_id: &str,
    mnemonic: &str,
    time: u64,
) -> PathBuf {
    let repo = AppRepoWriter::new(root, repo_id, &Keys::from_mnemonic(mnemonic));
    repo.write_snapshot(AppSnapshot {
        version: 2,
        token: time,
        name: "Other Phone".into(),
        ..Default::default()
    })
}

/// Writes a file snapshot without files into a repo, e.g. to simulate
/// another device's backup (or a leftover from an old key) in the same folder.
pub fn write_minimal_file_snapshot(
    root: &Path,
    repo_id: &str,
    mnemonic: &str,
    time: i64,
) -> PathBuf {
    let repo = FileRepoWriter::new(root, repo_id, &Keys::from_mnemonic(mnemonic));
    repo.write_snapshot(&BackupSnapshot {
        name: "Other Phone".into(),
        time_start: time,
        time_end: time + 1000,
        ..Default::default()
    })
}

/// Builds a SQLite database with a Seedvault-like `kv_entry` table.
fn build_kv_db(rows: &[(&str, &[u8])]) -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("kv.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute(
        "CREATE TABLE kv_entry (key TEXT PRIMARY KEY, value BLOB NOT NULL)",
        [],
    )
    .unwrap();
    for (key, value) in rows {
        conn.execute(
            "INSERT INTO kv_entry (key, value) VALUES (?1, ?2)",
            rusqlite::params![key, value],
        )
        .unwrap();
    }
    drop(conn);
    fs::read(path).unwrap()
}

/// Builds a full-backup tar with entries under `apps/<package>/`.
fn build_full_tar(package: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o600);
        header.set_mtime(1_500_000_000);
        header.set_entry_type(tar::EntryType::Regular);
        builder
            .append_data(&mut header, format!("apps/{package}/{path}"), *content)
            .unwrap();
    }
    builder.into_inner().unwrap()
}

/// Builds an uncompressed zip with the given entry names.
pub fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, content) in entries {
        writer.start_file(*name, options).unwrap();
        writer.write_all(content).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

// ── Running the binary ──────────────────────────────────────────────────────

pub struct RunResult {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl RunResult {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

impl std::fmt::Debug for RunResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "exit code: {:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

/// Runs `seednaut <args>` with `mnemonic` piped to stdin (the non-interactive
/// path used by scripts and scheduled jobs).
pub fn run(args: &[&std::ffi::OsStr], mnemonic: &str) -> RunResult {
    run_in_dir(args, mnemonic, None)
}

/// Like [`run`], optionally setting the child's working directory.
pub fn run_in_dir(args: &[&std::ffi::OsStr], mnemonic: &str, cwd: Option<&Path>) -> RunResult {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_seednaut"));
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn().expect("failed to start seednaut");
    if let Err(e) = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{mnemonic}\n").as_bytes())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        panic!("failed to write mnemonic to stdin: {e}");
    }
    let Output {
        status,
        stdout,
        stderr,
    } = child.wait_with_output().unwrap();
    RunResult {
        code: status.code(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }
}

/// Convenience wrapper: `seednaut <command> <path> [extra...]`.
pub fn run_cmd(command: &str, path: &Path, extra: &[&str], mnemonic: &str) -> RunResult {
    let mut args: Vec<&std::ffi::OsStr> = vec![command.as_ref(), path.as_os_str()];
    args.extend(extra.iter().map(|s| std::ffi::OsStr::new(*s)));
    run(&args, mnemonic)
}

/// Finds the single subdirectory of `dir` whose name starts with `prefix`
/// (extract output dirs are named `<index>_<type>_<local time>`).
pub fn find_subdir(dir: &Path, prefix: &str) -> PathBuf {
    let matches: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir() && p.file_name().unwrap().to_string_lossy().starts_with(prefix))
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "expected exactly one dir starting with '{prefix}' in {}: {matches:?}",
        dir.display()
    );
    matches.into_iter().next().unwrap()
}

/// Flips one byte in the middle of a file, keeping its length.
pub fn corrupt(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    fs::write(path, bytes).unwrap();
}
