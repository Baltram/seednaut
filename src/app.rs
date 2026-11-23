use anyhow::{Result, bail};
use indicatif::ProgressBar;
use std::path::PathBuf;
use std::time::Duration;

use crate::engine::crypto::{DerivedKeys, derive_keys};
use crate::engine::scanner::{DiscoveryFailure, FailureKind, discover_snapshots};
use crate::engine::types::SnapshotInfo;
use crate::ui::mnemonic::get_mnemonic;

pub struct AppContext {
    pub input_path: PathBuf,
    pub derived_keys: DerivedKeys,
    /// Never empty: initialization fails if no snapshot could be loaded.
    pub snapshots: Vec<SnapshotInfo>,
    /// Snapshot files and folders that could not be loaded.
    pub discovery_failures: Vec<DiscoveryFailure>,
}

impl AppContext {
    /// Returns the snapshots with the given indices, or all snapshots if
    /// `indices` is empty. Fails if any index does not exist.
    pub fn select_snapshots(&self, indices: &[u32]) -> Result<Vec<&SnapshotInfo>> {
        let mut nonexistent: Vec<u32> = indices
            .iter()
            .copied()
            .filter(|i| !self.snapshots.iter().any(|s| s.index == *i))
            .collect();
        nonexistent.sort_unstable();
        nonexistent.dedup();

        if !nonexistent.is_empty() {
            let list = nonexistent
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let available = match self.snapshots.len() {
                1 => "1".to_string(),
                n => format!("1-{n}"),
            };
            if nonexistent.len() == 1 {
                bail!("Snapshot {list} does not exist (available: {available})");
            }
            bail!("Snapshots {list} do not exist (available: {available})");
        }

        Ok(self
            .snapshots
            .iter()
            .filter(|s| indices.is_empty() || indices.contains(&s.index))
            .collect())
    }
}

/// Prints discovery problems to stderr. Snapshots provably made with a
/// different mnemonic are summarized in one line; everything else is listed.
fn report_failures(failures: &[DiscoveryFailure]) {
    let different_key = failures
        .iter()
        .filter(|f| f.kind == FailureKind::DifferentKey)
        .count();
    if different_key > 0 {
        eprintln!("Skipped {different_key} snapshot(s) encrypted with a different mnemonic.");
    }

    let problems: Vec<_> = failures
        .iter()
        .filter(|f| f.kind != FailureKind::DifferentKey)
        .collect();
    if !problems.is_empty() {
        eprintln!("Warning: some snapshots could not be loaded:");
        for f in problems {
            eprintln!("  - {f}");
        }
    }
}

pub fn init_context(input_path: PathBuf) -> Result<AppContext> {
    if !input_path.exists() {
        bail!(
            "The specified input path does not exist: {}",
            input_path.display()
        );
    }

    let mnemonic = get_mnemonic()?;
    let derived_keys = derive_keys(&mnemonic)?;

    let spinner_style = crate::ui::style::spinner();
    let spinner = ProgressBar::new_spinner().with_style(spinner_style);
    spinner.enable_steady_tick(Duration::from_millis(80));
    spinner.set_message("Discovering and decrypting snapshots...");

    let discovery = discover_snapshots(&input_path, &derived_keys)?;
    spinner.finish_and_clear();
    let (snapshots, failed) = (discovery.snapshots, discovery.failed);

    if snapshots.is_empty() {
        if failed.is_empty() {
            bail!(
                "No supported Seedvault snapshots found in {} (expected .snapshot or .SeedSnap files).",
                input_path.display()
            );
        }
        let other: Vec<_> = failed
            .iter()
            .filter(|f| !f.kind.is_key_related())
            .cloned()
            .collect();
        report_failures(&other);
        if failed.iter().any(|f| f.kind.is_key_related()) {
            bail!("No snapshots could be decrypted. The mnemonic may be incorrect.");
        }
        bail!("No snapshots could be loaded.");
    }

    eprintln!("Discovered {} snapshot(s).", snapshots.len());
    report_failures(&failed);

    Ok(AppContext {
        input_path,
        derived_keys,
        snapshots,
        discovery_failures: failed,
    })
}
