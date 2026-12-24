use crate::AppContext;
use crate::cli::ExtractArgs;
use crate::engine::fetcher::{AppChunkFetcher, ChunkFetcher, FileChunkFetcher};
use crate::engine::reassembler;
use crate::engine::types::pb::{calyxos as pb_calyxos, seedvault as pb_seedvault};
use crate::engine::types::{AppChunkId, FileChunkId, RawSnapshot, SnapshotInfo, SnapshotType};
use crate::ui::{eprintln_above, println_above, style};
use crate::util::output::{self, OutputFile};
use crate::util::{path as safe_path, sqlite, tar};

use anyhow::{Context, Result, bail};
use indicatif::{MultiProgress, ProgressBar};
use rayon::prelude::*;
use regex::Regex;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use zip::ZipArchive;

/// Converts a millisecond timestamp to a modification time, if valid on this platform.
fn mtime_from_ms(ms: i64) -> Option<filetime::FileTime> {
    if ms <= 0 {
        return None;
    }
    output::safe_filetime((ms / 1000) as u64, (ms % 1000 * 1_000_000) as u32)
}

/// Validates that `out_dir` is non-empty and that no existing ancestor
/// (including `out_dir` itself) is a non-directory or dangling symlink.
pub fn validate_output_dir(out_dir: &Path) -> Result<()> {
    if out_dir.as_os_str().is_empty() {
        bail!("Output path must not be empty");
    }
    let normalized: PathBuf = out_dir.components().collect();
    for ancestor in normalized.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.is_dir()
                    || (meta.is_symlink() && fs::metadata(ancestor).is_ok_and(|m| m.is_dir()))
                {
                    break;
                }
                bail!(
                    "Output path exists but is not a directory: {}",
                    ancestor.display()
                );
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Invalid output path '{}'", out_dir.display()));
            }
        }
    }
    Ok(())
}

/// Validates `--out` and compiles `--match` without creating any directories.
pub fn validate_extract_args(args: &ExtractArgs) -> Result<Option<Regex>> {
    validate_output_dir(&args.out_dir)?;
    args.pattern_str
        .as_deref()
        .map(|s| Regex::new(s).context("Invalid regex pattern"))
        .transpose()
}

/// Extracts data from selected snapshots into the output directory,
/// optionally filtering by regex pattern and enabling export mode.
pub fn extract_snapshots(ctx: &AppContext, args: &ExtractArgs) -> Result<()> {
    let snapshots_to_process = ctx.select_snapshots(&args.selector.snapshots)?;
    let match_pattern = validate_extract_args(args)?;

    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&args.out_dir).with_context(|| {
        format!(
            "Failed to create output directory '{}'",
            args.out_dir.display()
        )
    })?;

    println!(
        "Extracting from {} snapshot(s) into {}...",
        snapshots_to_process.len(),
        args.out_dir.display()
    );

    let multi_progress = MultiProgress::new();

    let mut all_errors: Vec<String> = Vec::new();
    let mut total_succeeded = 0usize;
    let opts = ExtractOptions {
        out_dir: &args.out_dir,
        match_pattern: match_pattern.as_ref(),
        export_mode: args.export,
        fs_props: OnceLock::new(),
        mp: &multi_progress,
    };

    for s_info in snapshots_to_process {
        let time_str = crate::util::date::format_filename(s_info.timestamp);
        let type_str = match s_info.snapshot_type() {
            SnapshotType::App => "apps",
            SnapshotType::File => "files",
        };
        let dir_name = format!("{}_{}_{}", s_info.index, type_str, time_str);
        let snapshot_out_dir = args.out_dir.join(&dir_name);

        let pb_main = multi_progress.add(ProgressBar::new(1));
        pb_main.set_style(style::snapshot_spinner());
        pb_main.set_message(format!("{} ({})", s_info.index, s_info.name));
        let finish = |message: String| {
            pb_main.finish_and_clear();
            println_above(&multi_progress, &format!("Snapshot {message}"));
        };

        let label = if type_str == "apps" {
            "package"
        } else {
            "file"
        };

        let (succeeded, snap_errors) = match &s_info.raw_snapshot {
            RawSnapshot::App(snapshot) => {
                match extract_app_snapshot(ctx, s_info, snapshot, &snapshot_out_dir, &opts) {
                    Ok(result) => result,
                    Err(e) => {
                        finish(format!(
                            "{} ({}) - FAILED (setup error)",
                            s_info.index, s_info.name,
                        ));
                        all_errors.push(format!(
                            "Snapshot {} ({}): {:#}",
                            s_info.index, s_info.name, e,
                        ));
                        continue;
                    }
                }
            }
            RawSnapshot::File(snapshot) => {
                match extract_file_snapshot(ctx, s_info, snapshot, &snapshot_out_dir, &opts) {
                    Ok(result) => result,
                    Err(e) => {
                        finish(format!(
                            "{} ({}) - FAILED (setup error)",
                            s_info.index, s_info.name,
                        ));
                        all_errors.push(format!(
                            "Snapshot {} ({}): {:#}",
                            s_info.index, s_info.name, e,
                        ));
                        continue;
                    }
                }
            }
        };

        let failed_count = snap_errors.len();
        total_succeeded += succeeded;
        all_errors.extend(snap_errors);

        if succeeded == 0 && failed_count == 0 && match_pattern.is_some() {
            finish(format!("{} ({}) - no matches", s_info.index, s_info.name));
        } else if failed_count > 0 {
            let s_plural = if succeeded == 1 { "" } else { "s" };
            finish(format!(
                "{} ({}) - {} {}{} extracted, {} failed to {}",
                s_info.index, s_info.name, succeeded, label, s_plural, failed_count, dir_name,
            ));
        } else {
            finish(format!(
                "{} ({}) - {} {}{} extracted to {}",
                s_info.index,
                s_info.name,
                succeeded,
                label,
                if succeeded == 1 { "" } else { "s" },
                dir_name,
            ));
        }
    }

    if !all_errors.is_empty() {
        eprintln!("\nErrors during extraction:");
        for err in &all_errors {
            eprintln!("  - {}", err);
        }
        anyhow::bail!("Extraction completed with {} error(s)", all_errors.len());
    }

    if total_succeeded == 0 && match_pattern.is_some() {
        eprintln!("\nWarning: No packages or files matched the pattern.");
    } else {
        println!("\nExtraction complete.");
    }
    Ok(())
}

struct ExtractOptions<'a> {
    out_dir: &'a Path,
    match_pattern: Option<&'a Regex>,
    export_mode: bool,
    fs_props: OnceLock<safe_path::FsProperties>,
    mp: &'a MultiProgress,
}

impl ExtractOptions<'_> {
    fn fs_props(&self) -> safe_path::FsProperties {
        *self
            .fs_props
            .get_or_init(|| safe_path::FsProperties::probe(self.out_dir))
    }
}

fn extract_app_snapshot(
    ctx: &AppContext,
    s_info: &SnapshotInfo,
    snapshot: &pb_seedvault::Snapshot,
    snapshot_out_dir: &Path,
    opts: &ExtractOptions<'_>,
) -> Result<(usize, Vec<String>)> {
    let packages: Vec<_> = snapshot
        .apps
        .iter()
        .filter(|(pkg_name, _)| opts.match_pattern.is_none_or(|p| p.is_match(pkg_name)))
        .collect();

    if packages.is_empty() && opts.match_pattern.is_some() {
        return Ok((0, Vec::new()));
    }

    fs::create_dir_all(snapshot_out_dir)?;
    let json_path = snapshot_out_dir.join("_seedvault_snapshot.json");
    let snapshot_json = crate::util::proto::serialize_app_snapshot(snapshot)?;
    output::write(&json_path, snapshot_json.as_bytes())?;

    let blobs = Arc::new(snapshot.blobs.clone());
    let repo_path = s_info.repo_path.clone();
    let app_key = ctx.derived_keys.app_stream_key;

    let pb = opts.mp.add(ProgressBar::new(packages.len() as u64));
    pb.set_style(style::bar_cyan());
    pb.set_prefix(format!("Snapshot {}", s_info.index));

    let errors = Mutex::new(Vec::new());
    let succeeded = AtomicUsize::new(0);

    packages.par_iter().for_each_init(
        || AppChunkFetcher::new(&repo_path, app_key, blobs.clone()).map_err(|e| format!("{e:#}")),
        |fetcher_result, (pkg_name, app_meta)| {
            pb.set_message(format!("{}...", pkg_name));

            let fetcher = match fetcher_result.as_ref() {
                Ok(f) => f,
                Err(msg) => {
                    errors
                        .lock()
                        .unwrap()
                        .push(format!("{}: {}", pkg_name, msg));
                    pb.inc(1);
                    return;
                }
            };

            let result = (|| -> Result<()> {
                safe_path::validate_single_component(pkg_name)?;
                let pkg_name_norm = safe_path::normalize_component(OsStr::new(pkg_name));
                let pkg_dir = snapshot_out_dir.join(&pkg_name_norm);
                fs::create_dir_all(&pkg_dir)?;

                if !app_meta.chunk_ids.is_empty() {
                    let chunk_ids: Vec<AppChunkId> = app_meta
                        .chunk_ids
                        .iter()
                        .map(|bytes| AppChunkId::try_from(bytes.as_slice()))
                        .collect::<Result<_, _>>()?;

                    match pb_seedvault::snapshot::BackupType::try_from(app_meta.r#type) {
                        Ok(pb_seedvault::snapshot::BackupType::Kv) => {
                            if opts.export_mode {
                                let kv_dir = pkg_dir.join("kv");
                                fs::create_dir_all(&kv_dir)?;
                                let out_json = kv_dir.join("export.json");

                                let mut buffer = Vec::new();
                                reassembler::reassemble_data(chunk_ids, fetcher, &mut buffer)?;
                                sqlite::export_sqlite_to_json(&buffer, &out_json)?;
                            } else {
                                let db_path =
                                    pkg_dir.join(format!("{}.db", pkg_name_norm.to_string_lossy()));
                                let mut file = OutputFile::create(&db_path)?;
                                reassembler::reassemble_data(chunk_ids, fetcher, &mut file)?;
                                file.commit()?;
                            }
                        }
                        Ok(pb_seedvault::snapshot::BackupType::Full) => {
                            if opts.export_mode {
                                let data_dir = pkg_dir.join("full").join("data");
                                let reader =
                                    reassembler::ReassemblingReader::new(fetcher, chunk_ids);
                                let warn = |w: &str| eprintln_above(opts.mp, w);
                                tar::safe_extract_tar(
                                    reader,
                                    &data_dir,
                                    pkg_name,
                                    opts.fs_props(),
                                    &warn,
                                )?;
                            } else {
                                let tar_path = pkg_dir.join("data.tar");
                                let mut file = OutputFile::create(&tar_path)?;
                                reassembler::reassemble_data(chunk_ids, fetcher, &mut file)?;
                                file.commit()?;
                            }
                        }
                        _ => bail!("Unknown backup type for package {}", pkg_name),
                    }
                }

                if let Some(apk) = &app_meta.apk {
                    let apk_out_dir = pkg_dir.join("apk");
                    fs::create_dir_all(&apk_out_dir)?;
                    reassembler::reassemble_apk(apk, fetcher, &apk_out_dir)?;
                }

                Ok(())
            })();

            match result {
                Ok(()) => {
                    succeeded.fetch_add(1, Ordering::SeqCst);
                }
                Err(e) => {
                    errors
                        .lock()
                        .unwrap()
                        .push(format!("{}: {:#}", pkg_name, e));
                }
            }
            pb.inc(1);
        },
    );

    pb.finish_and_clear();
    let errors = errors.into_inner().unwrap();
    Ok((succeeded.load(Ordering::SeqCst), errors))
}

struct FileToExtract<'a> {
    components: Vec<String>,
    display_path: String,
    dest_path: PathBuf,
    chunk_ids: &'a [String],
    zip_index: i32,
    last_modified: i64,
}

fn build_file_to_extract<'a>(
    kind: &str,
    volume: &str,
    name: &str,
    path: &str,
    chunk_ids: &'a [String],
    zip_index: i32,
    last_modified: i64,
) -> Result<FileToExtract<'a>> {
    let mut components = Vec::new();
    if !volume.is_empty() {
        safe_path::validate_single_component(volume)
            .with_context(|| format!("Unsafe {kind} file volume"))?;
        components.push(volume.to_string());
    }

    safe_path::validate_single_component(name)
        .with_context(|| format!("Unsafe {kind} file name"))?;

    let parent = safe_path::validate_optional_relative_components(path)
        .with_context(|| format!("Unsafe {kind} file parent path"))?;
    components.extend(parent);

    components.push(name.to_string());

    if zip_index < 0 {
        bail!("{kind} file has invalid negative zip_index {zip_index}");
    }

    if zip_index > 0 && chunk_ids.len() != 1 {
        bail!(
            "{kind} file has zip_index {zip_index} but {} chunk IDs; \
             zip-backed files must have exactly 1 chunk ID",
            chunk_ids.len()
        );
    }

    let display_path = components.join("/");

    Ok(FileToExtract {
        components,
        display_path,
        dest_path: PathBuf::new(),
        chunk_ids,
        zip_index,
        last_modified,
    })
}

fn extract_file_snapshot(
    ctx: &AppContext,
    s_info: &SnapshotInfo,
    snapshot: &pb_calyxos::BackupSnapshot,
    snapshot_out_dir: &Path,
    opts: &ExtractOptions<'_>,
) -> Result<(usize, Vec<String>)> {
    let repo_path = s_info.repo_path.clone();
    let file_key = ctx.derived_keys.file_stream_key;
    let chunk_id_key = ctx.derived_keys.chunk_id_key;

    // Each entry with its path as stored in the snapshot, used to report and
    // filter entries that fail validation.
    let entries = snapshot
        .media_files
        .iter()
        .map(|f| {
            let file = build_file_to_extract(
                "media",
                &f.volume,
                &f.name,
                &f.path,
                &f.chunk_ids,
                f.zip_index,
                f.last_modified,
            );
            (
                safe_path::format_snapshot_file_path(&f.volume, &f.path, &f.name),
                file,
            )
        })
        .chain(snapshot.document_files.iter().map(|f| {
            let file = build_file_to_extract(
                "document",
                &f.volume,
                &f.name,
                &f.path,
                &f.chunk_ids,
                f.zip_index,
                f.last_modified,
            );
            (
                safe_path::format_snapshot_file_path(&f.volume, &f.path, &f.name),
                file,
            )
        }));

    let mut all_files = Vec::new();
    let mut errors = Vec::new();
    for (stored, file) in entries {
        let filter_path = match &file {
            Ok(f) => f.display_path.as_str(),
            Err(_) => stored.as_str(),
        };
        if opts.match_pattern.is_some_and(|p| !p.is_match(filter_path)) {
            continue;
        }
        match file {
            Ok(f) => all_files.push(f),
            Err(e) => errors.push(format!("{stored}: {e:#}")),
        }
    }

    if all_files.is_empty() && errors.is_empty() && opts.match_pattern.is_some() {
        return Ok((0, Vec::new()));
    }

    fs::create_dir_all(snapshot_out_dir)?;
    let json_path = snapshot_out_dir.join("_seedvault_snapshot.json");
    let snapshot_json = crate::util::proto::serialize_file_snapshot(snapshot)?;
    output::write(&json_path, snapshot_json.as_bytes())?;

    let file_count = all_files.len();

    let pb = opts.mp.add(ProgressBar::new(file_count as u64));
    pb.set_style(style::bar_cyan());
    pb.set_prefix(format!("Snapshot {}", s_info.index));

    // Reserve parent directories first so a file clashing with a folder or
    // volume name is renamed instead of renaming the folder.
    if !all_files.is_empty() {
        let mut mapper = safe_path::PathMapper::with_fs(opts.fs_props());
        for file in &all_files {
            mapper.reserve_parent_dirs(&file.components);
        }
        all_files.retain_mut(|file| {
            let (dest, renamed) =
                match mapper.resolve_components(&file.components, snapshot_out_dir) {
                    Ok(resolved) => resolved,
                    Err(e) => {
                        errors.push(format!(
                            "{}: Failed to resolve output path: {e:#}",
                            file.display_path
                        ));
                        pb.inc(1);
                        return false;
                    }
                };
            if renamed {
                eprintln_above(
                    opts.mp,
                    &format!(
                        "Warning: Renamed backup file for host compatibility: \
                         original='{}' -> extracted='{}'",
                        file.display_path,
                        dest.strip_prefix(snapshot_out_dir)
                            .unwrap_or(&dest)
                            .display(),
                    ),
                );
            }
            file.dest_path = dest;
            true
        });
    }

    // Separate regular files from those stored inside zip chunks.
    // Metadata validation above guarantees that any non-zero zip_index has
    // exactly one chunk ID and is non-negative.
    let mut regular_files = Vec::new();
    let mut zipped_files_by_chunk: HashMap<String, Vec<FileToExtract>> = HashMap::new();

    for file in all_files {
        if file.zip_index > 0 {
            let chunk_id = file.chunk_ids[0].clone();
            zipped_files_by_chunk
                .entry(chunk_id)
                .or_default()
                .push(file);
        } else {
            regular_files.push(file);
        }
    }

    let errors = Mutex::new(errors);
    let succeeded = AtomicUsize::new(0);

    regular_files.par_iter().for_each_init(
        || FileChunkFetcher::new(&repo_path, file_key, chunk_id_key).map_err(|e| format!("{e:#}")),
        |fetcher_result, file| {
            let fetcher = match fetcher_result.as_ref() {
                Ok(f) => f,
                Err(msg) => {
                    errors
                        .lock()
                        .unwrap()
                        .push(format!("{}: {msg}", file.display_path));
                    pb.inc(1);
                    return;
                }
            };
            pb.set_message(file.display_path.clone());

            let chunk_ids: Vec<FileChunkId> = match file
                .chunk_ids
                .iter()
                .map(|hex| FileChunkId::from_str(hex))
                .collect::<Result<_, _>>()
            {
                Ok(ids) => ids,
                Err(e) => {
                    errors
                        .lock()
                        .unwrap()
                        .push(format!("{}: {:#}", file.display_path, e));
                    pb.inc(1);
                    return;
                }
            };

            let out_path = &file.dest_path;

            let result = (|| -> Result<()> {
                let mut out_file = OutputFile::create(out_path)?;
                reassembler::reassemble_data(chunk_ids, fetcher, &mut out_file)?;
                out_file.commit_with_mtime(mtime_from_ms(file.last_modified), &|w| {
                    eprintln_above(opts.mp, w)
                })
            })();

            match result {
                Ok(()) => {
                    succeeded.fetch_add(1, Ordering::SeqCst);
                }
                Err(e) => {
                    errors
                        .lock()
                        .unwrap()
                        .push(format!("{}: {:#}", file.display_path, e));
                }
            }
            pb.inc(1);
        },
    );

    // Process zip chunks in parallel (one chunk = one zip archive with multiple files).
    zipped_files_by_chunk.into_par_iter().for_each_init(
        || FileChunkFetcher::new(&repo_path, file_key, chunk_id_key).map_err(|e| format!("{e:#}")),
        |fetcher_result, (zip_chunk_hex, files_in_zip): (String, Vec<FileToExtract>)| {
            let fail_all = |cause: String| {
                let mut errors = errors.lock().unwrap();
                for file in &files_in_zip {
                    errors.push(format!(
                        "{}: zip chunk {zip_chunk_hex}: {cause}",
                        file.display_path
                    ));
                    pb.inc(1);
                }
            };
            let fetcher = match fetcher_result.as_ref() {
                Ok(f) => f,
                Err(msg) => return fail_all(msg.clone()),
            };
            let zip_chunk_id = match FileChunkId::from_str(&zip_chunk_hex) {
                Ok(id) => id,
                Err(e) => return fail_all(format!("{e:#}")),
            };
            let zip_data = match fetcher.fetch_chunk(zip_chunk_id) {
                Ok(data) => data,
                Err(e) => return fail_all(format!("{e:#}")),
            };
            let mut archive = match ZipArchive::new(Cursor::new(zip_data)) {
                Ok(a) => a,
                Err(e) => return fail_all(format!("{e:#}")),
            };

            for file in files_in_zip {
                pb.set_message(file.display_path.clone());

                let entry_name = file.zip_index.to_string();
                let mut zip_file = match archive.by_name(&entry_name) {
                    Ok(f) => f,
                    Err(e) => {
                        errors.lock().unwrap().push(format!(
                            "{}: zip chunk {zip_chunk_hex}, entry {entry_name}: {e:#}",
                            file.display_path
                        ));
                        pb.inc(1);
                        continue;
                    }
                };

                let out_path = &file.dest_path;

                let result = (|| -> Result<()> {
                    let mut out_file = OutputFile::create(out_path)?;
                    std::io::copy(&mut zip_file, &mut out_file)?;
                    out_file.commit_with_mtime(mtime_from_ms(file.last_modified), &|w| {
                        eprintln_above(opts.mp, w)
                    })
                })();

                match result {
                    Ok(()) => {
                        succeeded.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(e) => {
                        errors
                            .lock()
                            .unwrap()
                            .push(format!("{}: {:#}", file.display_path, e));
                    }
                }
                pb.inc(1);
            }
        },
    );

    pb.finish_and_clear();
    let errors = errors.into_inner().unwrap();
    Ok((succeeded.load(Ordering::SeqCst), errors))
}
