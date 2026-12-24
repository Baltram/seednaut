//! End-to-end tests: run the `seednaut` binary against generated, encrypted
//! backups and check exit codes, output and extracted files.

mod common;

use common::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

/// Converts a `/`-separated relative path to the host's native form.
fn native(path: &str) -> PathBuf {
    path.split('/').collect()
}

/// Picks one chunk file out of the standard fixture.
type ChunkSelector = fn(&ChunkPaths) -> &PathBuf;

fn assert_file_eq(path: &Path, expected: &[u8]) {
    let actual = fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(actual, expected, "content mismatch for {}", path.display());
}

// ── list / inspect ──────────────────────────────────────────────────────────

#[test]
fn list_shows_both_snapshots() {
    let fx = Fixture::standard();
    let r = run_cmd("list", &fx.root, &[], MNEMONIC);
    assert!(r.success(), "{r:?}");

    let app_line = r
        .stdout
        .lines()
        .find(|l| l.starts_with("1) "))
        .expect("no snapshot 1");
    assert!(app_line.contains("App Backup"), "{r:?}");
    assert!(app_line.contains("\"Test Phone\""), "{r:?}");
    let file_line = r
        .stdout
        .lines()
        .find(|l| l.starts_with("2) "))
        .expect("no snapshot 2");
    assert!(file_line.contains("File Backup"), "{r:?}");

    assert!(r.stdout.contains(APP_REPO_ID), "{r:?}");
    assert!(r.stdout.contains(&format!("{FILE_REPO_ID}.sv")), "{r:?}");
}

#[test]
fn list_referenced_prints_sorted_deduplicated_repo_files() {
    let fx = Fixture::standard();

    // Unreferenced files in the repositories must not appear in the output.
    let orphan_app = fx.root.join(APP_REPO_ID).join("ff").join("ff".repeat(32));
    fs::create_dir_all(orphan_app.parent().unwrap()).unwrap();
    fs::write(&orphan_app, b"orphan").unwrap();
    let orphan_file = fx
        .root
        .join(format!("{FILE_REPO_ID}.sv"))
        .join("ee")
        .join("ee".repeat(32));
    fs::create_dir_all(orphan_file.parent().unwrap()).unwrap();
    fs::write(&orphan_file, b"orphan").unwrap();

    let mut expected_app = vec![
        fx.app_snapshot.clone(),
        fx.chunks.kv_db.clone(),
        fx.chunks.full_tar_part1.clone(),
        fx.chunks.full_tar_part2.clone(),
        fx.chunks.shared_apk.clone(),
        fx.chunks.full_split_apk.clone(),
        fx.chunks.icon.clone(),
    ];
    let mut expected_file = vec![
        fx.file_snapshot.clone(),
        fx.chunks.media_part1.clone(),
        fx.chunks.media_part2.clone(),
        fx.chunks.document.clone(),
        fx.chunks.zip.clone(),
    ];
    let mut expected_all = expected_app.clone();
    expected_all.extend(expected_file.iter().cloned());

    let sort_display = |paths: &mut [PathBuf]| -> Vec<String> {
        paths.sort_by(|a, b| {
            a.as_os_str()
                .as_encoded_bytes()
                .cmp(b.as_os_str().as_encoded_bytes())
        });
        paths.iter().map(|p| p.display().to_string()).collect()
    };

    let expected_all_sorted = sort_display(&mut expected_all);
    let expected_app_sorted = sort_display(&mut expected_app);
    let expected_file_sorted = sort_display(&mut expected_file);

    let r = run_cmd("list", &fx.root, &["--referenced"], MNEMONIC);
    assert!(r.success(), "{r:?}");
    let actual: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(actual, expected_all_sorted, "{r:?}");

    let r = run_cmd("list", &fx.root, &["--referenced", "1"], MNEMONIC);
    assert!(r.success(), "{r:?}");
    let actual: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(actual, expected_app_sorted, "{r:?}");

    let r = run_cmd("list", &fx.root, &["--referenced", "2"], MNEMONIC);
    assert!(r.success(), "{r:?}");
    let actual: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(actual, expected_file_sorted, "{r:?}");

    // Removing a chunk file on disk still lists it without error.
    fs::remove_file(&fx.chunks.document).unwrap();
    let r = run_cmd("list", &fx.root, &["--referenced", "2"], MNEMONIC);
    assert!(r.success(), "{r:?}");
    assert_eq!(
        r.stdout.lines().collect::<Vec<_>>(),
        expected_file_sorted,
        "{r:?}"
    );

    // Cross-snapshot deduplication: a second snapshot reusing shared_apk adds
    // only its own snapshot file, not a duplicate blob line.
    add_app_snapshot_with_shared_apk(&fx, true);
    let r = run_cmd("list", &fx.root, &["--referenced"], MNEMONIC);
    assert!(r.success(), "{r:?}");
    let actual: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(actual.len(), expected_all_sorted.len() + 1, "{r:?}");
    assert_eq!(
        actual
            .iter()
            .filter(|&&l| l == fx.chunks.shared_apk.to_str().unwrap())
            .count(),
        1,
        "{r:?}"
    );

    // Unloadable snapshots warn on stderr and do not fail `list --referenced`.
    write_minimal_app_snapshot(
        &fx.root,
        "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0",
        OTHER_MNEMONIC,
        APP_SNAPSHOT_TIME + 2000,
    );
    let r = run_cmd("list", &fx.root, &["--referenced"], MNEMONIC);
    assert!(r.success(), "{r:?}");
    assert_eq!(
        r.stdout.lines().count(),
        expected_all_sorted.len() + 1,
        "{r:?}"
    );
    assert!(
        r.stderr
            .contains("Skipped 1 snapshot(s) encrypted with a different mnemonic."),
        "{r:?}"
    );
}

#[test]
fn list_referenced_fails_without_output_on_missing_blob_metadata() {
    let fx = Fixture::standard();
    let repo = AppRepoWriter::new(&fx.root, APP_REPO_ID, &Keys::from_mnemonic(MNEMONIC));
    let mut apps = std::collections::HashMap::new();
    apps.insert(
        "org.example.broken".to_string(),
        pb::seedvault::snapshot::App {
            chunk_ids: vec![vec![0xAB; 32]],
            ..Default::default()
        },
    );
    repo.write_snapshot(pb::seedvault::Snapshot {
        version: 2,
        token: APP_SNAPSHOT_TIME + 1000,
        name: "Broken".into(),
        apps,
        ..Default::default()
    });

    // All snapshots fails with empty stdout.
    let r = run_cmd("list", &fx.root, &["--referenced"], MNEMONIC);
    assert!(!r.success(), "{r:?}");
    assert!(r.stdout.is_empty(), "{r:?}");
    assert!(r.stderr.contains("org.example.broken"), "{r:?}");
    assert!(r.stderr.contains("Blob metadata not found"), "{r:?}");

    // Selecting only an intact snapshot still succeeds.
    let r = run_cmd("list", &fx.root, &["--referenced", "2"], MNEMONIC);
    assert!(r.success(), "{r:?}");
    assert!(!r.stdout.is_empty(), "{r:?}");
}

#[test]
fn inspect_shows_packages_and_files() {
    let fx = Fixture::standard();
    let r = run_cmd("inspect", &fx.root, &[], MNEMONIC);
    assert!(r.success(), "{r:?}");

    assert!(
        r.stdout.contains(&format!("{KV_PACKAGE} (K/V) [APK]")),
        "{r:?}"
    );
    assert!(
        r.stdout.contains(&format!("{FULL_PACKAGE} (FULL) [APK]")),
        "{r:?}"
    );
    for file in &fx.files {
        let line = format!("  - {}", file.relative_path);
        assert!(r.stdout.contains(&line), "missing '{line}' in {r:?}");
    }
}

#[test]
fn inspect_raw_json_returns_selected_snapshots_as_an_array() {
    let fx = Fixture::standard();
    let inspect = |args: &[&str]| {
        let r = run_cmd("inspect", &fx.root, args, MNEMONIC);
        assert!(r.success(), "{r:?}");
        serde_json::from_str::<Vec<serde_json::Value>>(&r.stdout).unwrap()
    };
    let all = inspect(&["--raw-json"]);
    assert_eq!(all.len(), 2);
    assert!(all[0]["apps"][KV_PACKAGE].is_object());
    assert_eq!(all[1]["mediaFiles"][0]["name"], "IMG_0001.jpg");
    assert_eq!(inspect(&["2", "--raw-json"]), all[1..]);
}

#[test]
fn inspect_selected_snapshot_only() {
    let fx = Fixture::standard();
    let r = run_cmd("inspect", &fx.root, &["2"], MNEMONIC);
    assert!(r.success(), "{r:?}");
    assert!(r.stdout.contains("--- Snapshot 2 Contents"), "{r:?}");
    assert!(!r.stdout.contains("--- Snapshot 1 Contents"), "{r:?}");
    assert!(!r.stdout.contains(KV_PACKAGE), "{r:?}");
}

// ── verify ──────────────────────────────────────────────────────────────────

#[test]
fn verify_intact_backup_succeeds() {
    let fx = Fixture::standard();
    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(r.success(), "{r:?}");
    assert!(r.stdout.contains("Verification successful"), "{r:?}");
}

/// Every kind of chunk must be checked: corrupting any one of them fails.
#[test]
fn verify_fails_on_corrupted_chunk() {
    let cases: &[(&str, ChunkSelector)] = &[
        ("K/V data", |c| &c.kv_db),
        ("full data, second chunk", |c| &c.full_tar_part2),
        ("shared APK", |c| &c.shared_apk),
        ("APK split", |c| &c.full_split_apk),
        ("icon", |c| &c.icon),
        ("media file, second chunk", |c| &c.media_part2),
        ("document", |c| &c.document),
        ("zip chunk", |c| &c.zip),
    ];
    for (label, chunk) in cases {
        let fx = Fixture::standard();
        corrupt(chunk(&fx.chunks));
        let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
        assert!(!r.success(), "corrupted {label} not detected: {r:?}");
        assert!(
            r.stderr.contains("  - ERROR: Verification failed for "),
            "{label}: {r:?}"
        );
        assert!(
            r.stderr.contains("Verification failed with "),
            "{label}: {r:?}"
        );
        assert!(
            !r.stdout.contains("Verification successful"),
            "{label}: {r:?}"
        );
    }
}

#[test]
fn verify_fails_on_missing_chunk() {
    let cases: &[(&str, ChunkSelector)] = &[
        ("full data, first chunk", |c| &c.full_tar_part1),
        ("media file, first chunk", |c| &c.media_part1),
    ];
    for (label, chunk) in cases {
        let fx = Fixture::standard();
        fs::remove_file(chunk(&fx.chunks)).unwrap();
        let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
        assert!(!r.success(), "missing {label} not detected: {r:?}");
        assert!(
            !r.stdout.contains("Verification successful"),
            "{label}: {r:?}"
        );
    }
}

/// Selecting a snapshot limits verification to it.
#[test]
fn verify_selected_snapshot_ignores_others() {
    let fx = Fixture::standard();
    corrupt(&fx.chunks.document);
    let r = run_cmd("verify", &fx.root, &["1"], MNEMONIC);
    assert!(r.success(), "{r:?}");
    let r = run_cmd("verify", &fx.root, &["2"], MNEMONIC);
    assert!(!r.success(), "{r:?}");
}

/// Results and errors must also appear when the output is not a terminal
/// (progress bars are hidden then).
#[test]
fn verify_reports_results_per_snapshot() {
    let fx = Fixture::standard();
    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(r.success(), "{r:?}");
    assert!(r.stdout.contains("] Snapshot 1 (Test Phone) - OK"), "{r:?}");
    assert!(r.stdout.contains("] Snapshot 2 (Test Phone) - OK"), "{r:?}");
}

#[test]
fn verify_names_failures_and_causes() {
    let fx = Fixture::standard();
    corrupt(&fx.chunks.kv_db);
    fs::remove_file(&fx.chunks.media_part1).unwrap();

    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(!r.success(), "{r:?}");
    assert!(
        r.stdout
            .contains("] Snapshot 1 (Test Phone) - FAILED with 1 error"),
        "{r:?}"
    );
    assert!(
        r.stdout
            .contains("] Snapshot 2 (Test Phone) - FAILED with 1 error"),
        "{r:?}"
    );

    let corrupted = format!(
        "  - ERROR: Verification failed for {KV_PACKAGE}: Failed to read chunk {}: \
         file content does not match its name",
        fx.chunks.kv_db.display()
    );
    assert!(r.stderr.contains(&corrupted), "{r:?}");
    let missing = format!(
        "  - ERROR: Verification failed for DCIM/Camera/IMG_0001.jpg: Chunk file {} is missing",
        fx.chunks.media_part1.display()
    );
    assert!(r.stderr.contains(&missing), "{r:?}");

    // The total is reported once, as the final error.
    assert_eq!(r.stderr.matches("2 errors").count(), 1, "{r:?}");
    assert!(!r.stdout.contains("2 errors"), "{r:?}");
}

/// Writes a second app snapshot with one package whose APK is `SHARED_APK`,
/// either stored in the standard fixture's blob or in a new one.
fn add_app_snapshot_with_shared_apk(fx: &Fixture, reuse_blob: bool) {
    let mut repo = AppRepoWriter::new(&fx.root, APP_REPO_ID, &Keys::from_mnemonic(MNEMONIC));
    let chunk = if reuse_blob {
        repo.reuse_blob(SHARED_APK, &fx.chunks.shared_apk)
    } else {
        repo.add_chunk(SHARED_APK).0
    };
    let mut apps = std::collections::HashMap::new();
    apps.insert(
        "org.example.later".to_string(),
        pb::seedvault::snapshot::App {
            apk: Some(pb::seedvault::snapshot::Apk {
                splits: vec![pb::seedvault::snapshot::Split {
                    name: "org.calyxos.seedvault.BASE_SPLIT".into(),
                    chunk_ids: vec![chunk],
                }],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    repo.write_snapshot(pb::seedvault::Snapshot {
        version: 2,
        token: APP_SNAPSHOT_TIME + 1000,
        name: "Later".into(),
        apps,
        ..Default::default()
    });
}

#[test]
fn verify_reports_shared_bad_chunk_for_every_user() {
    let fx = Fixture::standard();
    add_app_snapshot_with_shared_apk(&fx, true);
    corrupt(&fx.chunks.shared_apk);

    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(!r.success(), "{r:?}");
    for package in [KV_PACKAGE, FULL_PACKAGE, "org.example.later"] {
        let line = format!("  - ERROR: Verification failed for {package}: ");
        assert_eq!(r.stderr.matches(&line).count(), 1, "{package}: {r:?}");
    }
    assert!(
        r.stdout
            .contains("] Snapshot 1 (Later) - FAILED with 1 error"),
        "{r:?}"
    );
    assert!(
        r.stdout
            .contains("] Snapshot 2 (Test Phone) - FAILED with 2 errors"),
        "{r:?}"
    );
}

/// The same chunk stored in two different blob files is checked in both.
#[test]
fn verify_checks_each_blob_of_a_chunk() {
    let fx = Fixture::standard();
    add_app_snapshot_with_shared_apk(&fx, false);
    corrupt(&fx.chunks.shared_apk);

    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(!r.success(), "{r:?}");
    assert!(r.stdout.contains("] Snapshot 1 (Later) - OK"), "{r:?}");
    assert!(
        r.stdout
            .contains("] Snapshot 2 (Test Phone) - FAILED with 2 errors"),
        "{r:?}"
    );
}

#[test]
fn verify_counts_further_bad_chunks_of_an_item() {
    let fx = Fixture::standard();
    corrupt(&fx.chunks.full_tar_part1);
    corrupt(&fx.chunks.full_tar_part2);
    corrupt(&fx.chunks.full_split_apk);

    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(!r.success(), "{r:?}");
    let line = format!(
        "  - ERROR: Verification failed for {FULL_PACKAGE}: Failed to read chunk {}: ",
        fx.chunks.full_tar_part1.display()
    );
    assert!(r.stderr.contains(&line), "{r:?}");
    assert!(r.stderr.contains("(and 2 more bad chunks)"), "{r:?}");
    assert!(
        r.stdout
            .contains("] Snapshot 1 (Test Phone) - FAILED with 1 error"),
        "{r:?}"
    );
}

// ── extract ─────────────────────────────────────────────────────────────────

#[test]
#[cfg(unix)]
fn extract_creates_private_directories_and_preserves_existing_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let fx = Fixture::standard();
    let parent = fx.out_dir("parent");
    let new = parent.join("new");
    let existing = fx.out_dir("existing");
    fs::create_dir(&existing).unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o750)).unwrap();

    for out in [&new, &existing] {
        let r = run_cmd(
            "extract",
            &fx.root,
            &["--out", out.to_str().unwrap()],
            MNEMONIC,
        );
        assert!(r.success(), "{r:?}");
    }

    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&parent), 0o700);
    assert_eq!(mode(&new), 0o700);
    assert_eq!(mode(&existing), 0o750);
}

#[test]
fn extract_writes_raw_app_data() {
    let fx = Fixture::standard();
    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &["--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");
    assert!(r.stdout.contains("Extraction complete."), "{r:?}");

    let apps = find_subdir(&out, "1_apps_");

    let kv = apps.join(KV_PACKAGE);
    assert_file_eq(&kv.join(format!("{KV_PACKAGE}.db")), &fx.kv_db);
    assert_file_eq(&kv.join("apk").join("base.apk"), SHARED_APK);

    let full = apps.join(FULL_PACKAGE);
    assert_file_eq(&full.join("data.tar"), &fx.full_tar);
    assert_file_eq(&full.join("apk").join("base.apk"), SHARED_APK);
    assert_file_eq(&full.join("apk").join("config.en.apk"), FULL_SPLIT_APK);
}

#[test]
fn extract_writes_files_with_mtimes() {
    let fx = Fixture::standard();
    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &["--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");

    let files = find_subdir(&out, "2_files_");
    for file in &fx.files {
        let path = files.join(native(file.relative_path));
        assert_file_eq(&path, &file.content);
        let mtime = fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(
            mtime,
            UNIX_EPOCH + Duration::from_millis(file.last_modified as u64),
            "mtime mismatch for {}",
            path.display()
        );
    }
}

#[test]
fn extract_export_converts_app_data() {
    let fx = Fixture::standard();
    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &["--export", "--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");
    let apps = find_subdir(&out, "1_apps_");

    // K/V database -> JSON
    let json_path = apps.join(KV_PACKAGE).join("kv").join("export.json");
    let json: serde_json::Value = serde_json::from_slice(&fs::read(&json_path).unwrap()).unwrap();
    let rows = json["tables"]["kv_entry"]
        .as_array()
        .expect("kv_entry table");
    assert_eq!(rows.len(), KV_ROWS.len());
    for (key, value) in KV_ROWS {
        let row = rows
            .iter()
            .find(|r| r["key"] == *key)
            .unwrap_or_else(|| panic!("row '{key}' missing in {json}"));
        let encoded = row["value"]["__base64"].as_str().expect("base64 blob");
        use base64::Engine as _;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        assert_eq!(decoded, *value, "value of '{key}'");
    }
    assert!(
        !apps
            .join(KV_PACKAGE)
            .join(format!("{KV_PACKAGE}.db"))
            .exists()
    );

    // Full backup tar -> unpacked, with the `apps/<package>/` prefix stripped
    let data = apps.join(FULL_PACKAGE).join("full").join("data");
    for (path, content) in FULL_TAR_FILES {
        assert_file_eq(&data.join(native(path)), content);
    }
    assert!(!apps.join(FULL_PACKAGE).join("data.tar").exists());
}

#[test]
#[cfg(unix)]
fn extract_export_keeps_private_tar_file_modes() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::standard();
    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &["--export", "--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");

    let data = find_subdir(&out, "1_apps_")
        .join(FULL_PACKAGE)
        .join("full")
        .join("data");
    for (path, _) in FULL_TAR_FILES {
        let mode = fs::metadata(data.join(native(path)))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "mode of {path}");
    }
}

#[test]
fn extract_match_filters_packages_and_files() {
    let fx = Fixture::standard();
    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &[
            "--match",
            r"example\.kv$|notes\.txt$",
            "--out",
            out.to_str().unwrap(),
        ],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");

    let apps = find_subdir(&out, "1_apps_");
    assert!(apps.join(KV_PACKAGE).is_dir());
    assert!(!apps.join(FULL_PACKAGE).exists());

    let files = find_subdir(&out, "2_files_");
    assert!(files.join(native("Documents/notes.txt")).is_file());
    assert!(!files.join(native("Documents/small_a.txt")).exists());
    assert!(!files.join("DCIM").exists());
    assert!(!files.join("Download").exists());
}

#[test]
fn extract_match_uses_forward_slashes() {
    let fx = Fixture::standard();
    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &[
            "2",
            "--match",
            "DCIM/Camera",
            "--out",
            out.to_str().unwrap(),
        ],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");

    let files = find_subdir(&out, "2_files_");
    assert!(files.join(native("DCIM/Camera/IMG_0001.jpg")).is_file());
    assert!(!files.join("Documents").exists());
    assert!(!files.join("Download").exists());
}

#[test]
fn extract_selected_snapshot_only() {
    let fx = Fixture::standard();
    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &["2", "--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");
    find_subdir(&out, "2_files_");
    let entries: Vec<_> = fs::read_dir(&out).unwrap().collect();
    assert_eq!(entries.len(), 1, "only the selected snapshot is extracted");
}

/// Seedvault pads chunks, so the padding of a chunk near 1 MB can spill into a
/// second encrypted segment that holds nothing but padding.
#[test]
fn app_chunk_with_padding_in_second_segment() {
    let fx = Fixture::standard();
    let root = fx.out_dir("large");
    let apk = pseudo_random_bytes(1_040_000, 42);

    let compressed = zstd::encode_all(apk.as_slice(), 0).unwrap().len();
    assert!(
        4 + compressed < FIRST_SEGMENT_PLAINTEXT && FIRST_SEGMENT_PLAINTEXT < 4 + padme(compressed),
        "test data no longer puts only padding into the second segment"
    );

    let mut repo = AppRepoWriter::new(&root, APP_REPO_ID, &Keys::from_mnemonic(MNEMONIC));
    let (chunk, _) = repo.add_chunk(&apk);
    let mut apps = std::collections::HashMap::new();
    apps.insert(
        "org.example.large".to_string(),
        pb::seedvault::snapshot::App {
            apk: Some(pb::seedvault::snapshot::Apk {
                splits: vec![pb::seedvault::snapshot::Split {
                    name: "app.grapheneos.seedvault.BASE_SPLIT".into(),
                    chunk_ids: vec![chunk],
                }],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    repo.write_snapshot(pb::seedvault::Snapshot {
        version: 2,
        token: APP_SNAPSHOT_TIME,
        apps,
        ..Default::default()
    });

    let r = run_cmd("verify", &root, &[], MNEMONIC);
    assert!(r.success(), "{r:?}");

    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &root,
        &["--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");
    let apps_dir = find_subdir(&out, "1_apps_");
    assert_file_eq(
        &apps_dir
            .join("org.example.large")
            .join("apk")
            .join("base.apk"),
        &apk,
    );
}

#[test]
fn extract_reports_results_per_snapshot() {
    let fx = Fixture::standard();
    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &["--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");
    assert!(
        r.stdout
            .contains("Snapshot 1 (Test Phone) - 2 packages extracted to 1_apps_"),
        "{r:?}"
    );
    assert!(
        r.stdout
            .contains("Snapshot 2 (Test Phone) - 4 files extracted to 2_files_"),
        "{r:?}"
    );

    let r = run_cmd(
        "extract",
        &fx.root,
        &["--match", "no-such-name", "--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");
    assert!(
        r.stdout.contains("Snapshot 1 (Test Phone) - no matches"),
        "{r:?}"
    );
    assert!(
        r.stdout.contains("Snapshot 2 (Test Phone) - no matches"),
        "{r:?}"
    );
    assert!(
        r.stderr
            .contains("Warning: No packages or files matched the pattern."),
        "{r:?}"
    );
    assert!(!r.stdout.contains("Extraction complete."), "{r:?}");

    // Matching in at least one snapshot completes without the no-matches warning.
    let out_partial = fx.out_dir("out-partial");
    let r = run_cmd(
        "extract",
        &fx.root,
        &[
            "--match",
            "IMG_0001",
            "--out",
            out_partial.to_str().unwrap(),
        ],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");
    assert!(
        r.stdout.contains("Snapshot 1 (Test Phone) - no matches"),
        "{r:?}"
    );
    assert!(r.stdout.contains("Extraction complete."), "{r:?}");
    assert!(
        !r.stderr
            .contains("Warning: No packages or files matched the pattern."),
        "{r:?}"
    );
}

/// Adds a file snapshot (index 2) with one valid and two invalid entries.
fn add_file_snapshot_with_invalid_entries(fx: &Fixture) {
    let repo = FileRepoWriter::new(&fx.root, FILE_REPO_ID, &Keys::from_mnemonic(MNEMONIC));
    let (chunk, _) = repo.add_chunk(b"good");
    let entry = |name: &str, zip_index| pb::calyxos::BackupMediaFile {
        name: name.into(),
        path: "Pictures".into(),
        chunk_ids: vec![chunk.clone()],
        zip_index,
        ..Default::default()
    };
    repo.write_snapshot(&pb::calyxos::BackupSnapshot {
        name: "Invalid".into(),
        media_files: vec![entry("good.jpg", 0), entry("..", 0), entry("neg.jpg", -1)],
        time_start: 1_650_000_000_000,
        ..Default::default()
    });
}

#[test]
fn extract_fails_invalid_entries_individually() {
    let fx = Fixture::standard();
    add_file_snapshot_with_invalid_entries(&fx);
    let out = fx.out_dir("out");

    let r = run_cmd(
        "extract",
        &fx.root,
        &["2", "--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(!r.success(), "{r:?}");
    assert!(
        r.stdout
            .contains("Snapshot 2 (Invalid) - 1 file extracted, 2 failed to 2_files_"),
        "{r:?}"
    );
    assert!(
        r.stderr
            .contains("  - Pictures/..: Unsafe media file name: "),
        "{r:?}"
    );
    assert!(
        r.stderr
            .contains("  - Pictures/neg.jpg: media file has invalid negative zip_index -1"),
        "{r:?}"
    );
    assert_file_eq(
        &find_subdir(&out, "2_files_")
            .join("Pictures")
            .join("good.jpg"),
        b"good",
    );
}

#[test]
fn extract_ignores_invalid_entries_excluded_by_match() {
    let fx = Fixture::standard();
    add_file_snapshot_with_invalid_entries(&fx);
    let out = fx.out_dir("out");

    let r = run_cmd(
        "extract",
        &fx.root,
        &["2", "--match", "good", "--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");
    assert!(
        r.stdout
            .contains("Snapshot 2 (Invalid) - 1 file extracted to 2_files_"),
        "{r:?}"
    );
}

#[test]
fn extract_reports_every_file_of_a_missing_zip_chunk() {
    let fx = Fixture::standard();
    fs::remove_file(&fx.chunks.zip).unwrap();
    let out = fx.out_dir("out");

    let r = run_cmd(
        "extract",
        &fx.root,
        &["2", "--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(!r.success(), "{r:?}");
    for file in ["Documents/small_a.txt", "Download/small_b.txt"] {
        let line = format!("  - {file}: zip chunk ");
        assert!(r.stderr.contains(&line), "{file}: {r:?}");
    }
    assert!(r.stderr.contains("is missing"), "{r:?}");
    assert!(
        r.stdout
            .contains("Snapshot 2 (Test Phone) - 2 files extracted, 2 failed to 2_files_"),
        "{r:?}"
    );
    assert!(
        r.stderr.contains("Extraction completed with 2 error(s)"),
        "{r:?}"
    );
}

#[test]
fn extract_clashing_regular_and_zipped_files_in_snapshot_order() {
    let fx = Fixture::standard();
    let repo = FileRepoWriter::new(&fx.root, FILE_REPO_ID, &Keys::from_mnemonic(MNEMONIC));
    let (zip1, _) = repo.add_chunk(&build_zip(&[("1", b"first-zip")]));
    let (reg, _) = repo.add_chunk(b"second-regular");
    let (zip2, _) = repo.add_chunk(&build_zip(&[("1", b"third-zip")]));

    repo.write_snapshot(&pb::calyxos::BackupSnapshot {
        name: "Clashes".into(),
        media_files: vec![
            pb::calyxos::BackupMediaFile {
                name: "dup.txt".into(),
                path: "Documents".into(),
                chunk_ids: vec![zip1],
                zip_index: 1,
                ..Default::default()
            },
            pb::calyxos::BackupMediaFile {
                name: "dup.txt".into(),
                path: "Documents".into(),
                chunk_ids: vec![reg],
                ..Default::default()
            },
        ],
        document_files: vec![pb::calyxos::BackupDocumentFile {
            name: "dup.txt".into(),
            path: "Documents".into(),
            chunk_ids: vec![zip2],
            zip_index: 1,
            ..Default::default()
        }],
        time_start: 1_650_000_000_000,
        ..Default::default()
    });

    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &["2", "--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");

    let files = find_subdir(&out, "2_files_");
    assert_file_eq(&files.join(native("Documents/dup.txt")), b"first-zip");
    assert_file_eq(
        &files.join(native("Documents/dup (2).txt")),
        b"second-regular",
    );
    assert_file_eq(&files.join(native("Documents/dup (3).txt")), b"third-zip");
}

#[test]
fn extract_separates_non_primary_volumes() {
    let fx = Fixture::standard();
    let repo = FileRepoWriter::new(&fx.root, FILE_REPO_ID, &Keys::from_mnemonic(MNEMONIC));
    let (primary_chunk, _) = repo.add_chunk(b"internal");
    let (root_clash_chunk, _) = repo.add_chunk(b"root-file-same-name-as-volume");
    let (sd_photo_chunk, sd_photo_path) = repo.add_chunk(b"sdcard-photo");
    let (sd_doc_chunk, _) = repo.add_chunk(b"sdcard-doc");

    repo.write_snapshot(&pb::calyxos::BackupSnapshot {
        name: "Volumes".into(),
        media_files: vec![
            pb::calyxos::BackupMediaFile {
                name: "1a2b-3c4d".into(),
                path: "".into(),
                chunk_ids: vec![root_clash_chunk],
                ..Default::default()
            },
            pb::calyxos::BackupMediaFile {
                name: "IMG_0001.jpg".into(),
                path: "DCIM/Camera".into(),
                chunk_ids: vec![primary_chunk],
                ..Default::default()
            },
            pb::calyxos::BackupMediaFile {
                name: "IMG_0001.jpg".into(),
                path: "DCIM/Camera".into(),
                volume: "1a2b-3c4d".into(),
                chunk_ids: vec![sd_photo_chunk],
                ..Default::default()
            },
            pb::calyxos::BackupMediaFile {
                name: "evil.jpg".into(),
                path: "DCIM".into(),
                volume: "../escape".into(),
                chunk_ids: vec![],
                ..Default::default()
            },
        ],
        document_files: vec![pb::calyxos::BackupDocumentFile {
            name: "todo.txt".into(),
            path: "Notes".into(),
            volume: "1a2b-3c4d".into(),
            chunk_ids: vec![sd_doc_chunk],
            ..Default::default()
        }],
        time_start: 1_650_000_000_000,
        ..Default::default()
    });

    // inspect shows the volume prefix for non-primary files.
    let inspected = run_cmd("inspect", &fx.root, &["2"], MNEMONIC);
    assert!(inspected.success(), "{inspected:?}");
    assert!(
        inspected
            .stdout
            .contains("  - 1a2b-3c4d/DCIM/Camera/IMG_0001.jpg"),
        "{inspected:?}"
    );
    assert!(
        inspected.stdout.contains("  - 1a2b-3c4d/Notes/todo.txt"),
        "{inspected:?}"
    );

    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &["2", "--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(!r.success(), "{r:?}");
    assert!(
        r.stderr
            .contains("  - ../escape/DCIM/evil.jpg: Unsafe media file volume: "),
        "{r:?}"
    );

    let files = find_subdir(&out, "2_files_");
    assert_file_eq(
        &files.join("1a2b-3c4d (2)"),
        b"root-file-same-name-as-volume",
    );
    assert_file_eq(&files.join(native("DCIM/Camera/IMG_0001.jpg")), b"internal");
    assert_file_eq(
        &files.join(native("1a2b-3c4d/DCIM/Camera/IMG_0001.jpg")),
        b"sdcard-photo",
    );
    assert_file_eq(
        &files.join(native("1a2b-3c4d/Notes/todo.txt")),
        b"sdcard-doc",
    );

    let out_matched = fx.out_dir("out-matched");
    let r = run_cmd(
        "extract",
        &fx.root,
        &[
            "2",
            "--match",
            "^1a2b-3c4d/",
            "--out",
            out_matched.to_str().unwrap(),
        ],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");
    let matched = find_subdir(&out_matched, "2_files_");
    assert_file_eq(
        &matched.join(native("1a2b-3c4d/DCIM/Camera/IMG_0001.jpg")),
        b"sdcard-photo",
    );
    assert_file_eq(
        &matched.join(native("1a2b-3c4d/Notes/todo.txt")),
        b"sdcard-doc",
    );
    assert!(!matched.join("DCIM").exists());

    // verify includes the volume prefix when reporting a failed non-primary file.
    fs::remove_file(&sd_photo_path).unwrap();
    let verified = run_cmd("verify", &fx.root, &["2"], MNEMONIC);
    assert!(!verified.success(), "{verified:?}");
    assert!(
        verified
            .stderr
            .contains("Verification failed for 1a2b-3c4d/DCIM/Camera/IMG_0001.jpg:"),
        "{verified:?}"
    );
}

#[test]
fn extract_handles_special_chars_and_backslash_without_double_encoding() {
    let fx = Fixture::standard();
    let repo = FileRepoWriter::new(&fx.root, FILE_REPO_ID, &Keys::from_mnemonic(MNEMONIC));
    let (chunk1, _) = repo.add_chunk(b"special");
    let (chunk2, _) = repo.add_chunk(b"drive-like");

    repo.write_snapshot(&pb::calyxos::BackupSnapshot {
        name: "Special".into(),
        media_files: vec![
            pb::calyxos::BackupMediaFile {
                name: "100%\\a:b.txt".into(),
                path: "Notes:2026".into(),
                chunk_ids: vec![chunk1],
                ..Default::default()
            },
            pb::calyxos::BackupMediaFile {
                name: "a:b.txt".into(),
                path: ".".into(),
                chunk_ids: vec![chunk2],
                ..Default::default()
            },
        ],
        time_start: 1_650_000_000_000,
        ..Default::default()
    });

    let inspected = run_cmd("inspect", &fx.root, &["2"], MNEMONIC);
    assert!(inspected.success(), "{inspected:?}");
    assert!(
        inspected.stdout.contains("  - Notes:2026/100%\\a:b.txt"),
        "{inspected:?}"
    );
    assert!(inspected.stdout.contains("  - a:b.txt"), "{inspected:?}");

    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &[
            "2",
            "--match",
            r"Notes:2026/100%\\a:b\.txt|^a:b\.txt$",
            "--out",
            out.to_str().unwrap(),
        ],
        MNEMONIC,
    );
    assert!(r.success(), "{r:?}");

    let files = find_subdir(&out, "2_files_");
    #[cfg(windows)]
    {
        assert_file_eq(
            &files.join("Notes%3A2026").join("100%25%5Ca%3Ab.txt"),
            b"special",
        );
        assert_file_eq(&files.join("a%3Ab.txt"), b"drive-like");
    }
    #[cfg(not(windows))]
    {
        assert_file_eq(&files.join("Notes:2026").join("100%\\a:b.txt"), b"special");
        assert_file_eq(&files.join("a:b.txt"), b"drive-like");
    }
}

#[test]
fn extract_fails_on_corrupted_chunk() {
    let fx = Fixture::standard();
    corrupt(&fx.chunks.media_part1);
    let out = fx.out_dir("out");
    let r = run_cmd(
        "extract",
        &fx.root,
        &["--out", out.to_str().unwrap()],
        MNEMONIC,
    );
    assert!(!r.success(), "{r:?}");
    assert!(r.stderr.contains("IMG_0001.jpg"), "{r:?}");
    assert!(
        r.stdout
            .contains("Snapshot 2 (Test Phone) - 3 files extracted, 1 failed to 2_files_"),
        "{r:?}"
    );
    assert!(r.stderr.contains("Errors during extraction:"), "{r:?}");
    assert_eq!(r.stderr.matches("1 error(s)").count(), 1, "{r:?}");

    // The other files are still extracted, the failed one is not.
    let files = find_subdir(&out, "2_files_");
    assert!(files.join(native("Documents/notes.txt")).is_file());
    assert!(!files.join(native("DCIM/Camera/IMG_0001.jpg")).exists());
    assert_eq!(temp_files(&out), Vec::<PathBuf>::new());
}

/// Temporary files left in `dir` by interrupted writes.
fn temp_files(dir: &Path) -> Vec<PathBuf> {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .map(|e| e.unwrap().into_path())
        .filter(|p| p.to_string_lossy().ends_with(".part"))
        .collect()
}

#[test]
fn failed_extract_keeps_previously_extracted_files() {
    let fx = Fixture::standard();
    let out = fx.out_dir("out");
    let args = ["--out", out.to_str().unwrap()];
    let r = run_cmd("extract", &fx.root, &args, MNEMONIC);
    assert!(r.success(), "{r:?}");

    // Damage the second chunk of a file, the K/V database and the second
    // chunk of the full backup tar, then extract into the same folder again.
    corrupt(&fx.chunks.media_part2);
    corrupt(&fx.chunks.kv_db);
    corrupt(&fx.chunks.full_tar_part2);
    let r = run_cmd("extract", &fx.root, &args, MNEMONIC);
    assert!(!r.success(), "{r:?}");
    assert!(
        r.stderr.contains("Extraction completed with 3 error(s)"),
        "{r:?}"
    );

    let apps = find_subdir(&out, "1_apps_");
    assert_file_eq(
        &apps.join(KV_PACKAGE).join(format!("{KV_PACKAGE}.db")),
        &fx.kv_db,
    );
    assert_file_eq(&apps.join(FULL_PACKAGE).join("data.tar"), &fx.full_tar);
    let files = find_subdir(&out, "2_files_");
    let media = &fx.files[0];
    assert_file_eq(&files.join(native(media.relative_path)), &media.content);
    assert_eq!(temp_files(&out), Vec::<PathBuf>::new());
}

// ── loading snapshots and exit codes ────────────────────────────────────────

const ALL_COMMANDS: &[&str] = &["list", "inspect", "verify", "extract"];

/// Runs `command` on `path`, adding a fresh `--out` dir for extract.
fn run_any(fx: &Fixture, command: &str, path: &Path, extra: &[&str], mnemonic: &str) -> RunResult {
    let out = fx.out_dir(&format!("out-{command}"));
    let mut args = extra.to_vec();
    if command == "extract" {
        args.extend(["--out", out.to_str().unwrap()]);
    }
    run_cmd(command, path, &args, mnemonic)
}

#[test]
fn wrong_mnemonic_fails_all_commands() {
    let fx = Fixture::standard();
    for command in ALL_COMMANDS {
        let r = run_any(&fx, command, &fx.root, &[], OTHER_MNEMONIC);
        assert!(!r.success(), "{command}: {r:?}");
        assert!(
            r.stderr
                .contains("No snapshots could be decrypted. The mnemonic may be incorrect."),
            "{command}: {r:?}"
        );
    }
}

#[test]
fn folder_without_snapshots_fails_all_commands() {
    let fx = Fixture::standard();
    let empty = fx.out_dir("empty");
    fs::create_dir_all(&empty).unwrap();
    for command in ALL_COMMANDS {
        let r = run_any(&fx, command, &empty, &[], MNEMONIC);
        assert!(!r.success(), "{command}: {r:?}");
        assert!(
            r.stderr.contains("No supported Seedvault snapshots found"),
            "{command}: {r:?}"
        );
    }
}

#[test]
fn unknown_snapshot_index_fails_all_commands() {
    let fx = Fixture::standard();
    for command in ALL_COMMANDS {
        for indices in [&["99"][..], &["1", "99"][..]] {
            let r = run_any(&fx, command, &fx.root, indices, MNEMONIC);
            assert!(!r.success(), "{command} {indices:?}: {r:?}");
            assert!(
                r.stderr
                    .contains("Snapshot 99 does not exist (available: 1-2)"),
                "{command} {indices:?}: {r:?}"
            );
        }
    }
    assert!(!fx.out_dir("out-extract").exists(), "extract wrote output");
}

const HINT: &str = "If a snapshot that could not be decrypted is from another device, \
                    verify your own device's folder instead.";
const UNDECRYPTABLE: &str =
    "could not be decrypted (corrupted, or encrypted with a different mnemonic)";

/// Overwrites the version byte at the start of a repo file.
fn set_version_byte(path: &Path, version: u8) {
    let mut bytes = fs::read(path).unwrap();
    bytes[0] = version;
    fs::write(path, bytes).unwrap();
}

#[test]
fn corrupted_app_snapshot_fails_verify_only() {
    let fx = Fixture::standard();
    corrupt(&fx.app_snapshot);
    let line = format!(
        "{}: corrupted (file content does not match its name",
        fx.app_snapshot.display()
    );

    for command in ["list", "inspect", "extract"] {
        let r = run_any(&fx, command, &fx.root, &[], MNEMONIC);
        assert!(r.success(), "{command}: {r:?}");
        assert!(r.stderr.contains(&line), "{command}: {r:?}");
    }

    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(!r.success(), "{r:?}");
    assert!(
        r.stderr
            .contains("Verification failed with 1 error (1 snapshot could not be loaded)"),
        "{r:?}"
    );
    assert!(!r.stdout.contains(HINT), "{r:?}");

    let r = run_cmd("verify", &fx.root, &["1"], MNEMONIC);
    assert!(r.success(), "{r:?}");
}

#[test]
fn undecryptable_file_snapshot_fails_verify_with_hint() {
    let fx = Fixture::standard();
    corrupt(&fx.file_snapshot);

    let r = run_cmd("inspect", &fx.root, &[], MNEMONIC);
    assert!(r.success(), "{r:?}");
    assert!(r.stderr.contains(UNDECRYPTABLE), "{r:?}");

    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(!r.success(), "{r:?}");
    assert!(r.stdout.contains(HINT), "{r:?}");
}

#[test]
fn file_snapshot_with_damaged_header_is_reported_as_corrupted() {
    let fx = Fixture::standard();
    // Byte 0 is the version, byte 1 the encryption header length.
    let mut bytes = fs::read(&fx.file_snapshot).unwrap();
    bytes[1] ^= 0xff;
    fs::write(&fx.file_snapshot, bytes).unwrap();

    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(!r.success(), "{r:?}");
    assert!(
        r.stderr.contains("corrupted (invalid encryption header)"),
        "{r:?}"
    );
    assert!(!r.stdout.contains(HINT), "{r:?}");
}

#[test]
fn file_snapshot_with_invalid_content_is_reported_as_corrupted() {
    let fx = Fixture::standard();
    let keys = Keys::from_mnemonic(MNEMONIC);
    let repo = FileRepoWriter::new(&fx.root, FILE_REPO_ID, &keys);
    // Decrypts fine, but is not a valid protobuf message.
    let path = repo.write_snapshot_bytes(1_650_000_000_000, &[0xff; 16]);

    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(!r.success(), "{r:?}");
    assert!(
        r.stderr
            .contains(&format!("{}: corrupted (", path.display())),
        "{r:?}"
    );
}

#[test]
fn unsupported_snapshot_version_fails_verify() {
    let fx = Fixture::standard();
    set_version_byte(&fx.file_snapshot, 1);

    let r = run_cmd("list", &fx.root, &[], MNEMONIC);
    assert!(r.success(), "{r:?}");
    let line = format!(
        "{}: unsupported file snapshot version 1",
        fx.file_snapshot.display()
    );
    assert!(r.stderr.contains(&line), "{r:?}");

    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(!r.success(), "{r:?}");
}

#[test]
fn no_loadable_snapshot_fails_all_commands() {
    let fx = Fixture::standard();
    corrupt(&fx.app_snapshot);
    set_version_byte(&fx.file_snapshot, 1);

    for command in ALL_COMMANDS {
        let r = run_any(&fx, command, &fx.root, &[], MNEMONIC);
        assert!(!r.success(), "{command}: {r:?}");
        assert!(
            r.stderr.contains("No snapshots could be loaded."),
            "{command}: {r:?}"
        );
        assert!(
            r.stderr
                .contains(&format!("{}: ", fx.app_snapshot.display())),
            "{r:?}"
        );
        assert!(
            r.stderr
                .contains(&format!("{}: ", fx.file_snapshot.display())),
            "{r:?}"
        );
    }
}

#[test]
fn app_snapshot_from_other_mnemonic_is_skipped() {
    let fx = Fixture::standard();
    let other_repo = "b1".repeat(32);
    write_minimal_app_snapshot(&fx.root, &other_repo, OTHER_MNEMONIC, 1_800_000_000_000);

    for command in ALL_COMMANDS {
        let r = run_any(&fx, command, &fx.root, &[], MNEMONIC);
        assert!(r.success(), "{command}: {r:?}");
        assert!(
            r.stderr
                .contains("Skipped 1 snapshot(s) encrypted with a different mnemonic."),
            "{command}: {r:?}"
        );
        assert!(
            !r.stderr.contains("could not be loaded"),
            "{command}: {r:?}"
        );
        if *command == "verify" {
            assert!(r.stdout.contains("Verification successful"), "{r:?}");
        }
    }
}

#[test]
fn file_snapshot_from_other_mnemonic_fails_verify_of_all_snapshots() {
    let fx = Fixture::standard();
    for repo in ["b1b1b1b1b1b1b1b1", FILE_REPO_ID] {
        let other = write_minimal_file_snapshot(&fx.root, repo, OTHER_MNEMONIC, 1_650_000_000_000);
        let line = format!("{}: {UNDECRYPTABLE}", other.display());

        let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
        assert!(!r.success(), "{repo}: {r:?}");
        assert!(r.stdout.contains(HINT), "{repo}: {r:?}");

        let r = run_cmd("verify", &fx.root, &["1", "2"], MNEMONIC);
        assert!(r.success(), "{repo}: {r:?}");
        let r = run_cmd("list", &fx.root, &[], MNEMONIC);
        assert!(r.success(), "{repo}: {r:?}");
        assert!(r.stderr.contains(&line), "{repo}: {r:?}");

        fs::remove_file(other).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn unreadable_folder_fails_verify_only_if_it_can_hold_snapshots() {
    use std::os::unix::fs::PermissionsExt;

    let fx = Fixture::standard();
    let lost_found = fx.root.join("lost+found");
    fs::create_dir(&lost_found).unwrap();
    let repo = fx.file_snapshot.parent().unwrap().to_path_buf();
    let set_mode =
        |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();

    set_mode(&lost_found, 0o000);
    if fs::read_dir(&lost_found).is_ok() {
        eprintln!("skipped: permissions are not enforced (running as root?)");
        set_mode(&lost_found, 0o755);
        return;
    }
    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(r.success(), "unrelated folder should be ignored: {r:?}");

    set_mode(&repo, 0o000);
    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    set_mode(&repo, 0o755);
    set_mode(&lost_found, 0o755);
    assert!(!r.success(), "{r:?}");
    assert!(
        r.stderr
            .contains(&format!("{}: could not be read", repo.display())),
        "{r:?}"
    );
    assert!(
        r.stderr
            .contains("Verification failed with 1 error (1 snapshot could not be loaded)"),
        "{r:?}"
    );
}

#[test]
fn verify_error_count_breaks_down_load_failures() {
    let fx = Fixture::standard();
    corrupt(&fx.chunks.kv_db);
    corrupt(&fx.chunks.document);
    write_minimal_file_snapshot(
        &fx.root,
        "b1b1b1b1b1b1b1b1",
        OTHER_MNEMONIC,
        1_650_000_000_000,
    );

    let r = run_cmd("verify", &fx.root, &[], MNEMONIC);
    assert!(!r.success(), "{r:?}");
    assert!(
        r.stderr.contains(
            "Verification failed with 3 errors (2 in verified snapshots, 1 snapshot could not be loaded)"
        ),
        "{r:?}"
    );
    assert!(
        r.stderr.contains("Some snapshots could not be loaded:"),
        "{r:?}"
    );
    assert!(r.stdout.contains(HINT), "{r:?}");
}

#[test]
fn extract_validates_out_and_match_before_mnemonic() {
    let fx = Fixture::standard();
    let blocker = fx.out_dir("not-a-dir");
    fs::write(&blocker, b"x").unwrap();

    for bad_out in [
        blocker.clone(),
        PathBuf::from(format!("{}/", blocker.display())),
        blocker.join("nested"),
    ] {
        let r = run_cmd(
            "extract",
            &fx.root,
            &["--out", bad_out.to_str().unwrap()],
            "",
        );
        assert!(!r.success(), "{r:?}");
        assert!(r.stderr.contains("not a directory"), "{r:?}");
        assert!(!r.stderr.contains("No mnemonic"), "{r:?}");
    }

    #[cfg(unix)]
    {
        let dangling = fx.out_dir("dangling-link");
        std::os::unix::fs::symlink(fx.out_dir("missing-target"), &dangling).unwrap();
        for bad_out in [
            dangling.clone(),
            PathBuf::from(format!("{}/", dangling.display())),
        ] {
            let r = run_cmd(
                "extract",
                &fx.root,
                &["--out", bad_out.to_str().unwrap()],
                "",
            );
            assert!(!r.success(), "{r:?}");
            assert!(r.stderr.contains("not a directory"), "{r:?}");
            assert!(!r.stderr.contains("No mnemonic"), "{r:?}");
        }
    }

    let unused_out = fx.out_dir("should-not-be-created");
    let r = run_cmd(
        "extract",
        &fx.root,
        &["--out", unused_out.to_str().unwrap(), "--match", "["],
        "",
    );
    assert!(!r.success(), "{r:?}");
    assert!(r.stderr.contains("Invalid regex pattern"), "{r:?}");
    assert!(!r.stderr.contains("No mnemonic"), "{r:?}");
    assert!(!unused_out.exists());

    // Valid flags still leave --out uncreated if mnemonic reading fails.
    let r = run_cmd(
        "extract",
        &fx.root,
        &["--out", unused_out.to_str().unwrap(), "--match", "IMG"],
        "",
    );
    assert!(!r.success(), "{r:?}");
    assert!(r.stderr.contains("No mnemonic"), "{r:?}");
    assert!(!unused_out.exists());
}

#[cfg(unix)]
#[test]
fn non_utf8_path_argument_does_not_panic() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let bad_path = OsStr::from_bytes(b"/nonexistent/seednaut-\xff");

    let r = run(&[OsStr::new("list"), bad_path], "");
    assert_eq!(r.code, Some(1), "{r:?}");
    assert!(r.stderr.contains("does not exist"), "{r:?}");

    let r = run(&[bad_path], "");
    assert_eq!(r.code, Some(1), "{r:?}");
    assert!(r.stderr.contains("interactive terminal"), "{r:?}");
}

#[test]
fn verify_succeeds_from_inside_repo_dir_with_relative_paths() {
    use std::ffi::OsStr;

    let fx = Fixture::standard();
    let repo_dir = fx.app_snapshot.parent().unwrap();
    let snapshot_name = fx.app_snapshot.file_name().unwrap();

    for target in [snapshot_name, OsStr::new(".")] {
        let r = run_in_dir(&[OsStr::new("verify"), target], MNEMONIC, Some(repo_dir));
        assert!(r.success(), "target={target:?}: {r:?}");
        assert!(
            r.stdout.contains("Verification successful"),
            "target={target:?}: {r:?}"
        );
    }
}
