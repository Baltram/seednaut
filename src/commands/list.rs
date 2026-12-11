use crate::AppContext;
use crate::cli::ListArgs;
use crate::engine::fetcher;
use crate::engine::types::{AppChunkId, FileChunkId, RawSnapshot, SnapshotInfo};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufWriter, Write};
use std::path::{self, PathBuf};
use std::str::FromStr;

fn write_paths(paths: &[PathBuf]) -> io::Result<()> {
    let mut out = BufWriter::new(io::stdout().lock());
    for path in paths {
        #[cfg(unix)]
        {
            out.write_all(path.as_os_str().as_encoded_bytes())?;
            out.write_all(b"\n")?;
        }
        #[cfg(not(unix))]
        writeln!(out, "{}", path.display())?;
    }
    out.flush()
}

/// Prints every repository file referenced by `snapshots`, sorted and deduplicated.
fn list_referenced_files(snapshots: &[&SnapshotInfo]) -> Result<()> {
    let mut paths: HashSet<PathBuf> = HashSet::new();

    for s in snapshots {
        paths.insert(s.snapshot_path.clone());
        match &s.raw_snapshot {
            RawSnapshot::App(snapshot) => {
                let mut add_app_chunk = |bytes: &[u8], label: &str| -> Result<()> {
                    let id = AppChunkId::try_from(bytes).with_context(|| {
                        format!("Invalid chunk ID for {label} in snapshot {}", s.index)
                    })?;
                    let path = fetcher::app_chunk_path(&s.repo_path, &snapshot.blobs, id)
                        .with_context(|| {
                            format!("Failed to resolve {label} in snapshot {}", s.index)
                        })?;
                    paths.insert(path);
                    Ok(())
                };

                for bytes in &snapshot.icon_chunk_ids {
                    add_app_chunk(bytes, "snapshot icons")?;
                }
                for (pkg_name, app_meta) in &snapshot.apps {
                    for bytes in &app_meta.chunk_ids {
                        add_app_chunk(bytes, pkg_name)?;
                    }
                    if let Some(apk) = &app_meta.apk {
                        for split in &apk.splits {
                            let label = format!("{pkg_name} split '{}'", split.name);
                            for bytes in &split.chunk_ids {
                                add_app_chunk(bytes, &label)?;
                            }
                        }
                    }
                }
            }
            RawSnapshot::File(snapshot) => {
                for chunk_hex in snapshot
                    .media_files
                    .iter()
                    .flat_map(|f| &f.chunk_ids)
                    .chain(snapshot.document_files.iter().flat_map(|f| &f.chunk_ids))
                {
                    let id = FileChunkId::from_str(chunk_hex).with_context(|| {
                        format!("Invalid chunk ID '{chunk_hex}' in snapshot {}", s.index)
                    })?;
                    paths.insert(fetcher::file_chunk_path(&s.repo_path, id));
                }
            }
        }
    }

    let mut sorted: Vec<PathBuf> = paths.into_iter().collect();
    sorted.sort_unstable_by(|a, b| {
        a.as_os_str()
            .as_encoded_bytes()
            .cmp(b.as_os_str().as_encoded_bytes())
    });

    match write_paths(&sorted) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn write_list_output(
    input_path: &std::path::Path,
    snapshots_to_show: &[&SnapshotInfo],
    out: &mut impl Write,
) -> io::Result<()> {
    for s in snapshots_to_show {
        let ts_str = crate::util::date::format_display(s.timestamp);
        let type_str = match s.raw_snapshot {
            RawSnapshot::App(_) => "App Backup",
            RawSnapshot::File(_) => "File Backup",
        };
        writeln!(
            out,
            "{}) {} - {}: \"{}\"",
            s.index, ts_str, type_str, s.name
        )?;
    }
    writeln!(out)?;

    // Print a tree view of snapshot file locations.

    if !input_path.is_dir() {
        for s in snapshots_to_show {
            writeln!(out, "{} -> {}", s.snapshot_path.display(), s.index)?;
        }
        return out.flush();
    }

    let root_display = input_path.display().to_string();
    let root_display = root_display.trim_end_matches(path::is_separator);
    writeln!(out, "{}{}", root_display, path::MAIN_SEPARATOR)?;

    // Group snapshots by repository directory for tree rendering.
    let mut groups: BTreeMap<PathBuf, Vec<(String, u32)>> = BTreeMap::new();
    for s in snapshots_to_show {
        // The `repo_path` is the directory like ".../a1b2...c3d4" or ".../a1b2...c3d4.sv"
        let repo_path = s.snapshot_path.parent().unwrap_or(&s.snapshot_path);
        let repo_dir = repo_path
            .strip_prefix(input_path)
            .unwrap_or(repo_path)
            .to_path_buf();
        let snapshot_name = s
            .snapshot_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown.snapshot".to_string());

        groups
            .entry(repo_dir)
            .or_default()
            .push((snapshot_name, s.index));
    }

    let mut parent_iter = groups.iter().peekable();
    while let Some((parent, files)) = parent_iter.next() {
        let is_last_parent = parent_iter.peek().is_none();

        // Skip displaying empty parent paths (avoids redundant "/" nodes)
        if parent.as_os_str().is_empty() {
            // Files are at the tree root, display them directly
            let mut file_iter = files.iter().peekable();
            while let Some((name, index)) = file_iter.next() {
                let is_last_file = file_iter.peek().is_none() && is_last_parent;
                let file_prefix = if is_last_file {
                    "└── "
                } else {
                    "├── "
                };
                writeln!(out, "{}{} -> {}", file_prefix, name, index)?;
            }
        } else {
            // Display the parent directory and its children
            let parent_prefix = if is_last_parent {
                "└── "
            } else {
                "├── "
            };
            let child_indent = if is_last_parent { "    " } else { "│   " };

            writeln!(
                out,
                "{}{}{}",
                parent_prefix,
                parent.display(),
                path::MAIN_SEPARATOR
            )?;

            let mut file_iter = files.iter().peekable();
            while let Some((name, index)) = file_iter.next() {
                let is_last_file = file_iter.peek().is_none();
                let file_prefix = if is_last_file {
                    "└── "
                } else {
                    "├── "
                };
                writeln!(out, "{}{}{} -> {}", child_indent, file_prefix, name, index)?;
            }
        }
    }

    out.flush()
}

/// Lists the given snapshots, showing their timestamp, type, name, and location.
pub fn list_snapshots(ctx: &AppContext, args: &ListArgs) -> Result<()> {
    let snapshots_to_show: Vec<&SnapshotInfo> = ctx.select_snapshots(&args.selector.snapshots)?;

    if args.referenced {
        return list_referenced_files(&snapshots_to_show);
    }

    let mut out = BufWriter::new(io::stdout().lock());
    match write_list_output(&ctx.input_path, &snapshots_to_show, &mut out) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.into()),
    }
}
