use crate::AppContext;
use crate::cli::SnapshotSelector;
use crate::engine::fetcher::{AppChunkFetcher, ChunkFetcher, FileChunkFetcher};
use crate::engine::scanner::FailureKind;
use crate::engine::types::pb::{calyxos as pb_calyxos, seedvault as pb_seedvault};
use crate::engine::types::{AppChunkId, FileChunkId, RawSnapshot, SnapshotInfo};
use crate::ui::{eprintln_above, format_elapsed, println_above, style};
use crate::util::path as safe_path;

use anyhow::{Context, Result};
use indicatif::{MultiProgress, ProgressBar};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fmt::Display;
use std::path::Path;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

/// A chunk check, identified by the chunk file and the expected chunk ID.
type ChunkKey = (PathBuf, String);

/// Results of the chunk checks done so far in this run, so chunks shared
/// between packages, files and snapshots are only checked once.
type ChunkResults = HashMap<ChunkKey, Result<(), String>>;

/// A package, file or other unit of a snapshot whose chunks are verified together.
struct Item<C> {
    label: String,
    /// The item's chunk IDs, or why they could not be determined.
    chunks: Result<Vec<C>, String>,
}

/// Verifies all chunks in the given snapshots are readable and cryptographically valid.
/// Each chunk is checked once per run; checks run in parallel on a Rayon thread pool.
///
/// When all snapshots are selected, snapshot files that could not be loaded
/// count as errors too, except those provably made with a different mnemonic.
///
/// Note: verification checks integrity of individual chunks; it does not validate
/// semantic correctness of the snapshot data.
pub fn verify_snapshots(ctx: &AppContext, selector: &SnapshotSelector) -> Result<()> {
    let snapshots_to_process = ctx.select_snapshots(&selector.snapshots)?;
    let load_failures: Vec<_> = if selector.snapshots.is_empty() {
        ctx.discovery_failures
            .iter()
            .filter(|f| f.kind != FailureKind::DifferentKey)
            .collect()
    } else {
        Vec::new()
    };

    println!("Verifying {} snapshot(s)...", snapshots_to_process.len());
    let multi_progress = MultiProgress::new();
    let mut chunk_results = ChunkResults::new();
    let mut total_errors = 0;

    for s_info in snapshots_to_process {
        let pb = multi_progress.add(ProgressBar::new(1));
        pb.set_style(style::bar_cyan_elapsed());
        pb.set_message(format!("Snapshot {} ({})", s_info.index, s_info.name));

        let errors = match &s_info.raw_snapshot {
            RawSnapshot::App(snapshot) => {
                verify_app_snapshot(ctx, s_info, snapshot, &mut chunk_results, &multi_progress)?
            }
            RawSnapshot::File(snapshot) => {
                verify_file_snapshot(ctx, s_info, snapshot, &mut chunk_results, &multi_progress)?
            }
        };

        let result = if errors > 0 {
            total_errors += errors;
            format!("FAILED with {}", count_errors(errors))
        } else {
            "OK".to_string()
        };
        pb.finish_and_clear();
        println_above(
            &multi_progress,
            &format!(
                "[{}] Snapshot {} ({}) - {result}",
                format_elapsed(pb.elapsed()),
                s_info.index,
                s_info.name
            ),
        );
    }

    if load_failures
        .iter()
        .any(|f| f.kind == FailureKind::DifferentKeyOrCorrupted)
    {
        println!(
            "\nIf a snapshot that could not be decrypted is from another device, \
             verify your own device's folder instead."
        );
    }

    let not_loaded = match load_failures.len() {
        0 => None,
        1 => Some("1 snapshot could not be loaded".to_string()),
        n => Some(format!("{n} snapshots could not be loaded")),
    };
    let breakdown = match (&not_loaded, total_errors) {
        (None, _) => String::new(),
        (Some(not_loaded), 0) => format!(" ({not_loaded})"),
        (Some(not_loaded), n) => format!(" ({n} in verified snapshots, {not_loaded})"),
    };
    total_errors += load_failures.len();

    if total_errors > 0 {
        anyhow::bail!(
            "Verification failed with {}{breakdown}",
            count_errors(total_errors)
        );
    } else {
        println!("\nVerification successful. All chunks are valid.");
    }

    Ok(())
}

fn count_errors(n: usize) -> String {
    if n == 1 {
        "1 error".to_string()
    } else {
        format!("{n} errors")
    }
}

fn collect_app_chunk_ids(
    app_meta: &pb_seedvault::snapshot::App,
) -> anyhow::Result<Vec<AppChunkId>> {
    let mut all_chunks = Vec::new();

    for bytes in &app_meta.chunk_ids {
        all_chunks
            .push(AppChunkId::try_from(bytes.as_slice()).context("Invalid app data chunk ID")?);
    }

    if let Some(apk) = &app_meta.apk {
        for split in &apk.splits {
            for bytes in &split.chunk_ids {
                all_chunks.push(AppChunkId::try_from(bytes.as_slice()).with_context(|| {
                    format!("Invalid APK split chunk ID in split '{}'", split.name)
                })?);
            }
        }
    }

    Ok(all_chunks)
}

/// Verifies the chunks of `items` that were not checked yet in this run and
/// reports every item with bad chunks. Returns the number of such items.
fn verify_items<F, C>(
    items: &[Item<C>],
    new_fetcher: impl Fn() -> Result<F> + Sync + Send,
    chunk_results: &mut ChunkResults,
    mp: &MultiProgress,
    prefix: String,
) -> Result<usize>
where
    F: ChunkFetcher<ChunkId = C>,
    C: Display + Copy + Send + Sync,
{
    let resolver = new_fetcher()?;

    // Where each chunk is stored, per item. Chunks that can't be located
    // (e.g. missing snapshot metadata) fail without a check.
    let keys: Vec<Vec<(C, Result<ChunkKey, String>)>> = items
        .iter()
        .map(|item| {
            item.chunks
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|&chunk| {
                    let key = resolver
                        .chunk_path(chunk)
                        .map(|path| (path, chunk.to_string()))
                        .map_err(|e| format!("{e:#}"));
                    (chunk, key)
                })
                .collect()
        })
        .collect();

    let mut queued = HashSet::new();
    let to_check: Vec<(C, &ChunkKey)> = keys
        .iter()
        .flatten()
        .filter_map(|(chunk, key)| key.as_ref().ok().map(|key| (*chunk, key)))
        .filter(|(_, key)| !chunk_results.contains_key(*key) && queued.insert(*key))
        .collect();

    let pb = mp.add(ProgressBar::new(to_check.len() as u64));
    pb.set_style(style::bar_yellow());
    pb.set_prefix(prefix);
    pb.set_message("chunks");

    let checked: Vec<(ChunkKey, Result<(), String>)> = to_check
        .par_iter()
        .map_init(
            || new_fetcher().map_err(|e| format!("{e:#}")),
            |fetcher, (chunk, key)| {
                let result = match fetcher {
                    Ok(fetcher) => fetcher
                        .fetch_chunk(*chunk)
                        .map(|_| ())
                        .map_err(|e| format!("{e:#}")),
                    Err(msg) => Err(msg.clone()),
                };
                pb.inc(1);
                ((*key).clone(), result)
            },
        )
        .collect();
    pb.finish_and_clear();
    chunk_results.extend(checked);

    let mut failed_items = 0;
    for (item, item_keys) in items.iter().zip(&keys) {
        let mut seen = HashSet::new();
        let errors: Vec<&str> = match &item.chunks {
            Err(msg) => vec![msg.as_str()],
            Ok(_) => item_keys
                .iter()
                .filter_map(|(_, key)| match key {
                    Err(msg) => Some(msg.as_str()),
                    Ok(key) if !seen.insert(key) => None,
                    Ok(key) => chunk_results[key].as_ref().err().map(String::as_str),
                })
                .collect(),
        };
        let Some(first) = errors.first() else {
            continue;
        };
        failed_items += 1;
        let more = match errors.len() - 1 {
            0 => String::new(),
            1 => " (and 1 more bad chunk)".to_string(),
            n => format!(" (and {n} more bad chunks)"),
        };
        eprintln_above(
            mp,
            &format!(
                "  - ERROR: Verification failed for {}: {first}{more}",
                item.label
            ),
        );
    }
    Ok(failed_items)
}

fn verify_app_snapshot(
    ctx: &AppContext,
    s_info: &SnapshotInfo,
    snapshot: &pb_seedvault::Snapshot,
    chunk_results: &mut ChunkResults,
    mp: &MultiProgress,
) -> Result<usize> {
    let blobs = Arc::new(snapshot.blobs.clone());
    let repo_path = &s_info.repo_path;
    let app_key = ctx.derived_keys.app_stream_key;

    let icons = Item {
        label: "snapshot icons".to_string(),
        chunks: snapshot
            .icon_chunk_ids
            .iter()
            .map(|bytes| AppChunkId::try_from(bytes.as_slice()))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("Invalid icon chunk ID: {e}")),
    };
    let mut items = vec![icons];
    items.extend(snapshot.apps.iter().map(|(pkg_name, app_meta)| Item {
        label: pkg_name.clone(),
        chunks: collect_app_chunk_ids(app_meta).map_err(|e| format!("{e:#}")),
    }));

    verify_items(
        &items,
        || {
            AppChunkFetcher::new(repo_path, app_key, blobs.clone())
                .context("Failed to initialize app chunk fetcher")
        },
        chunk_results,
        mp,
        format!("Snapshot {}", s_info.index),
    )
}

fn format_snapshot_file_path(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_string()
    } else {
        let parent = safe_path::validate_relative_path(Path::new(path))
            .unwrap_or_else(|_| PathBuf::from(path));
        parent.join(name).to_string_lossy().into_owned()
    }
}

fn verify_file_snapshot(
    ctx: &AppContext,
    s_info: &SnapshotInfo,
    snapshot: &pb_calyxos::BackupSnapshot,
    chunk_results: &mut ChunkResults,
    mp: &MultiProgress,
) -> Result<usize> {
    let repo_path = &s_info.repo_path;
    let file_key = ctx.derived_keys.file_stream_key;
    let chunk_id_key = ctx.derived_keys.chunk_id_key;

    let item = |path: &str, name: &str, chunk_ids: &[String]| Item {
        label: format_snapshot_file_path(path, name),
        chunks: chunk_ids
            .iter()
            .map(|hex| {
                FileChunkId::from_str(hex).map_err(|e| format!("Invalid chunk ID {hex}: {e}"))
            })
            .collect(),
    };
    let items: Vec<Item<FileChunkId>> = snapshot
        .media_files
        .iter()
        .map(|f| item(&f.path, &f.name, &f.chunk_ids))
        .chain(
            snapshot
                .document_files
                .iter()
                .map(|f| item(&f.path, &f.name, &f.chunk_ids)),
        )
        .collect();

    verify_items(
        &items,
        || {
            FileChunkFetcher::new(repo_path, file_key, chunk_id_key)
                .context("Failed to initialize file chunk fetcher")
        },
        chunk_results,
        mp,
        format!("Snapshot {}", s_info.index),
    )
}
