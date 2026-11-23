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
        let line = format!("  - {}", native(file.relative_path).display());
        assert!(r.stdout.contains(&line), "missing '{line}' in {r:?}");
    }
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
            r.stdout.contains("Verification finished with"),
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

// ── extract ─────────────────────────────────────────────────────────────────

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
    assert!(apps.join("_seedvault_snapshot.json").is_file());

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
    assert!(files.join("_seedvault_snapshot.json").is_file());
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
                    name: "BASE_SPLIT".into(),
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

    // The other files are still extracted.
    let files = find_subdir(&out, "2_files_");
    assert!(files.join(native("Documents/notes.txt")).is_file());
}
