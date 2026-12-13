use crate::engine::crypto::{DerivedKeys, create_streaming_aead};
use crate::engine::decrypt::{DecryptError, RepoFileType, decrypt_and_decompress};
use crate::engine::types::{RawSnapshot, SnapshotInfo, pb};
use anyhow::Result;
use prost::Message;
use regex::Regex;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const APP_REPO_PATTERN: &str = r"^[a-f0-9]{64}$";
const FILE_REPO_PATTERN: &str = r"^[a-f0-9]{16}\.sv$";

/// Why a snapshot file (or part of the backup folder) could not be loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// An intact snapshot encrypted with a different mnemonic, e.g. from
    /// another device. Only provable for app snapshots, whose file name is
    /// the hash of their content.
    DifferentKey,
    /// Either encrypted with a different mnemonic or damaged at the start;
    /// the two cannot be told apart (file snapshots).
    DifferentKeyOrCorrupted,
    /// Damaged: altered content, invalid structure, or failed partway through.
    Corrupted,
    /// A format version this tool does not support.
    Unsupported,
    /// Could not be read from disk, or a backup folder could not be scanned.
    Unreadable,
}

impl FailureKind {
    /// True if the failure may be caused by a mnemonic that doesn't match.
    pub fn is_key_related(self) -> bool {
        matches!(self, Self::DifferentKey | Self::DifferentKeyOrCorrupted)
    }
}

/// A snapshot file (or folder) that discovery could not load.
#[derive(Debug, Clone)]
pub struct DiscoveryFailure {
    pub path: PathBuf,
    pub kind: FailureKind,
    pub detail: String,
}

impl fmt::Display for DiscoveryFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.display();
        match self.kind {
            // The decryption error adds nothing to these.
            FailureKind::DifferentKey => {
                write!(f, "{path}: encrypted with a different mnemonic")
            }
            FailureKind::DifferentKeyOrCorrupted => write!(
                f,
                "{path}: could not be decrypted (corrupted, or encrypted with a different mnemonic)"
            ),
            FailureKind::Corrupted => write!(f, "{path}: corrupted ({})", self.detail),
            FailureKind::Unsupported => write!(f, "{path}: {}", self.detail),
            FailureKind::Unreadable => write!(f, "{path}: could not be read ({})", self.detail),
        }
    }
}

/// Result of snapshot discovery, including any failures encountered.
pub struct DiscoveryResult {
    pub snapshots: Vec<SnapshotInfo>,
    pub failed: Vec<DiscoveryFailure>,
}

/// Classifies a decryption error of a snapshot file.
fn classify(error: &DecryptError, file_type: RepoFileType) -> FailureKind {
    match error {
        DecryptError::Io(_) => FailureKind::Unreadable,
        // App snapshots pass the content-hash check before decryption, so an
        // authentication failure means the file is intact but uses another key.
        DecryptError::Authentication => match file_type {
            RepoFileType::AppSnapshot => FailureKind::DifferentKey,
            _ => FailureKind::DifferentKeyOrCorrupted,
        },
        DecryptError::UnsupportedVersion(_) => FailureKind::Unsupported,
        DecryptError::HashMismatch { .. }
        | DecryptError::Malformed(_)
        | DecryptError::LaterSegment
        | DecryptError::InvalidPayload(_) => FailureKind::Corrupted,
    }
}

/// True if a folder scan error at `path` can hide snapshots: the input path
/// itself, a backup folder, a repo folder, or anything inside a repo folder.
/// Errors elsewhere (e.g. `lost+found` on a USB drive) are ignored.
fn is_relevant_scan_error(path: &Path, input_path: &Path, repo_regexes: &[&Regex]) -> bool {
    let is_repo = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| repo_regexes.iter().any(|r| r.is_match(n)))
    };
    path == input_path
        || path.file_name() == Some(OsStr::new(".SeedVaultAndroidBackup"))
        || is_repo(path)
        || path.parent().is_some_and(is_repo)
}

/// Scans the input path for app and file snapshots, decrypts them, and returns them sorted by time.
pub fn discover_snapshots(
    input_path: &Path,
    derived_keys: &DerivedKeys,
) -> Result<DiscoveryResult> {
    let app_repo_regex = Regex::new(APP_REPO_PATTERN).expect("Invalid app repo regex");
    let file_repo_regex = Regex::new(FILE_REPO_PATTERN).expect("Invalid file repo regex");

    let app_aead = create_streaming_aead(derived_keys.app_stream_key)?;
    let file_aead = create_streaming_aead(derived_keys.file_stream_key)?;

    let mut found_snapshots = Vec::new();
    let mut failures = Vec::new();

    let mut fail = |path: &Path, kind: FailureKind, detail: String| {
        failures.push(DiscoveryFailure {
            path: path.to_path_buf(),
            kind,
            detail,
        });
    };

    for entry in WalkDir::new(input_path) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                let path = e.path().unwrap_or(input_path).to_path_buf();
                if !is_relevant_scan_error(&path, input_path, &[&app_repo_regex, &file_repo_regex])
                {
                    continue;
                }
                let detail = e
                    .io_error()
                    .map(|io| io.to_string())
                    .unwrap_or_else(|| e.to_string());
                fail(&path, FailureKind::Unreadable, detail);
                continue;
            }
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        let file_name = match path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name,
            None => continue,
        };

        let Some(parent_dir) = path.parent() else {
            continue;
        };
        let repo_path = parent_dir.to_path_buf();

        let parent_name = parent_dir
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .filter(|name| app_repo_regex.is_match(name) || file_repo_regex.is_match(name))
            .or_else(|| {
                (parent_dir.file_name().is_none() || parent_dir == input_path || path == input_path)
                    .then(|| fs::canonicalize(path).ok())
                    .flatten()
                    .and_then(|c| {
                        c.parent()
                            .and_then(|p| p.file_name())
                            .and_then(|n| n.to_str())
                            .map(str::to_string)
                    })
            });
        let Some(parent_dir_name) = parent_name.as_deref() else {
            continue;
        };

        // Identify snapshot files by extension + parent directory naming convention.
        if file_name.ends_with(".snapshot") && app_repo_regex.is_match(parent_dir_name) {
            let file_type = RepoFileType::AppSnapshot;
            match decrypt_and_decompress(path, &*app_aead, file_type) {
                Ok(decrypted_bytes) => {
                    match pb::seedvault::Snapshot::decode(decrypted_bytes.as_slice()) {
                        Ok(snapshot) => {
                            let info = SnapshotInfo {
                                index: 0,
                                // App snapshots use `token` as the backup timestamp.
                                timestamp: snapshot.token,
                                name: snapshot.name.clone(),
                                snapshot_path: path.to_path_buf(),
                                repo_path,
                                raw_snapshot: RawSnapshot::App(snapshot),
                            };
                            found_snapshots.push(info);
                        }
                        Err(e) => fail(path, FailureKind::Corrupted, e.to_string()),
                    }
                }
                Err(e) => fail(path, classify(&e, file_type), e.to_string()),
            }
        } else if file_name.ends_with(".SeedSnap")
            && file_repo_regex.is_match(parent_dir_name)
            && let Some(timestamp_str) = path.file_stem().and_then(|s| s.to_str())
            && let Ok(timestamp) = timestamp_str.parse::<u64>()
        {
            let file_type = RepoFileType::FileSnapshot { timestamp };
            match decrypt_and_decompress(path, &*file_aead, file_type) {
                Ok(decrypted_bytes) => {
                    match pb::calyxos::BackupSnapshot::decode(decrypted_bytes.as_slice()) {
                        Ok(snapshot) => {
                            let info = SnapshotInfo {
                                index: 0,
                                // File snapshots use `time_start` as the backup timestamp.
                                timestamp: u64::try_from(snapshot.time_start).unwrap_or(0),
                                name: snapshot.name.clone(),
                                snapshot_path: path.to_path_buf(),
                                repo_path,
                                raw_snapshot: RawSnapshot::File(snapshot),
                            };
                            found_snapshots.push(info);
                        }
                        Err(e) => fail(path, FailureKind::Corrupted, e.to_string()),
                    }
                }
                Err(e) => fail(path, classify(&e, file_type), e.to_string()),
            }
        }
    }

    // Most recent first, tie-breaking by path for deterministic indices.
    found_snapshots.sort_by(|a, b| {
        b.timestamp
            .cmp(&a.timestamp)
            .then_with(|| a.snapshot_path.cmp(&b.snapshot_path))
    });

    for (i, s) in found_snapshots.iter_mut().enumerate() {
        s.index = (i + 1) as u32;
    }

    failures.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(DiscoveryResult {
        snapshots: found_snapshots,
        failed: failures,
    })
}
