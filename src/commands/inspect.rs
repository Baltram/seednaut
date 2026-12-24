use crate::AppContext;
use crate::cli::SnapshotSelector;
use crate::engine::types::{
    RawSnapshot, SnapshotInfo, pb::calyxos::BackupSnapshot as FileSnapshot,
    pb::seedvault::Snapshot as AppSnapshot, pb::seedvault::snapshot::BackupType as AppBackupType,
};
use crate::util::path as safe_path;
use anyhow::Result;
use std::io::{self, BufWriter, Write};

/// Helper to print details for an App backup snapshot.
fn inspect_app_snapshot(app_snapshot: &AppSnapshot, out: &mut impl Write) -> io::Result<()> {
    if app_snapshot.apps.is_empty() {
        return writeln!(out, "  This snapshot contains no app backups.");
    }

    // Deterministic output regardless of HashMap iteration order.
    let mut packages: Vec<_> = app_snapshot.apps.iter().collect();
    packages.sort_by_key(|(name, _)| name.to_lowercase());

    for (pkg_name, app_info) in packages {
        let type_str = match AppBackupType::try_from(app_info.r#type) {
            Ok(AppBackupType::Full) => "(FULL)",
            Ok(AppBackupType::Kv) => "(K/V)",
            _ => "(Unknown)",
        };
        let apk_str = if app_info.apk.is_some() { "[APK]" } else { "" };
        writeln!(out, "  - {} {} {}", pkg_name, type_str, apk_str)?;
    }
    Ok(())
}

/// Helper to print details for a File backup snapshot.
fn inspect_file_snapshot(file_snapshot: &FileSnapshot, out: &mut impl Write) -> io::Result<()> {
    let mut all_files: Vec<String> = Vec::new();

    for file in &file_snapshot.media_files {
        all_files.push(safe_path::format_snapshot_file_path(
            &file.volume,
            &file.path,
            &file.name,
        ));
    }

    for file in &file_snapshot.document_files {
        all_files.push(safe_path::format_snapshot_file_path(
            &file.volume,
            &file.path,
            &file.name,
        ));
    }

    if all_files.is_empty() {
        return writeln!(out, "  This snapshot contains no file backups.");
    }

    // Deterministic output.
    all_files.sort_by_key(|a| a.to_lowercase());

    for path_str in all_files {
        writeln!(out, "  - {}", path_str)?;
    }
    Ok(())
}

fn write_inspect_output(snapshots: &[&SnapshotInfo], out: &mut impl Write) -> io::Result<()> {
    for (i, s) in snapshots.iter().enumerate() {
        if i > 0 {
            writeln!(out)?;
        }
        writeln!(
            out,
            "--- Snapshot {} Contents: \"{}\" ({}) ---",
            s.index,
            s.name,
            crate::util::date::format_display(s.timestamp)
        )?;

        match &s.raw_snapshot {
            RawSnapshot::App(app_snapshot) => inspect_app_snapshot(app_snapshot, out)?,
            RawSnapshot::File(file_snapshot) => inspect_file_snapshot(file_snapshot, out)?,
        }
    }
    out.flush()
}

fn write_raw_json(snapshots: &[&SnapshotInfo], out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "[")?;
    for (i, snapshot) in snapshots.iter().enumerate() {
        if i > 0 {
            writeln!(out, ",")?;
        }
        let json = match &snapshot.raw_snapshot {
            RawSnapshot::App(app) => crate::util::proto::serialize_app_snapshot(app),
            RawSnapshot::File(file) => crate::util::proto::serialize_file_snapshot(file),
        }
        .map_err(io::Error::other)?;
        write!(out, "{json}")?;
    }
    writeln!(out, "\n]")?;
    out.flush()
}

/// List snapshot contents or print the selected snapshots as a JSON array.
pub fn inspect_snapshots(
    ctx: &AppContext,
    selector: &SnapshotSelector,
    raw_json: bool,
) -> Result<()> {
    let snapshots_to_inspect: Vec<&SnapshotInfo> = ctx.select_snapshots(&selector.snapshots)?;
    let mut out = BufWriter::new(io::stdout().lock());

    let result = if raw_json {
        write_raw_json(&snapshots_to_inspect, &mut out)
    } else {
        write_inspect_output(&snapshots_to_inspect, &mut out)
    };
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.into()),
    }
}
