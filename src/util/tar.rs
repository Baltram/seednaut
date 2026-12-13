use anyhow::{Context, Result};
use filetime::{FileTime, set_file_mtime};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use tar::{Archive, EntryType};

use super::output::{OutputFile, safe_filetime};
use super::path::{FsProperties, PathMapper};

/// Extracts a tar archive into a directory.
///
/// Regular files and directories are extracted with their modification time
/// and, on Unix, their permission bits, limited by the umask as `tar` does
/// for normal users. The owner always keeps read and write access, plus
/// execute on directories. Existing directories keep their permissions.
///
/// Symlinks with safe relative targets are extracted on Unix; they are
/// silently skipped on Windows. Hardlinks and special files are skipped
/// with a warning. Entry paths must stay relative: paths containing `..`,
/// leading `/`, or NUL bytes are rejected and skipped with a warning.
///
/// If an entry starts with `apps/<package_name>/`, that prefix is stripped so
/// files are written directly under `out_dir`.
///
/// Existing destination files may be overwritten. Warnings are passed to `warn`.
pub fn safe_extract_tar(
    reader: impl io::Read,
    out_dir: &Path,
    package_name: &str,
    fs_props: FsProperties,
    warn: &dyn Fn(&str),
) -> Result<()> {
    fs::create_dir_all(out_dir).context("Failed to create output directory for tar extraction")?;

    let mut archive = Archive::new(reader);

    let mut dir_mtimes: Vec<(PathBuf, FileTime)> = Vec::new();
    let mut mapper = PathMapper::with_fs(fs_props);

    for entry_result in archive.entries()? {
        let mut entry = entry_result.context("Failed to read tar entry")?;
        let entry_path_bytes = entry.path_bytes().into_owned();
        let entry_path_display = String::from_utf8_lossy(&entry_path_bytes);

        let parts = match super::path::validate_optional_posix_path_bytes(&entry_path_bytes) {
            Ok(p) => p,
            Err(e) => {
                warn(&format!(
                    "Warning: Skipping tar entry '{}': {:#}",
                    entry_path_display, e
                ));
                continue;
            }
        };

        let clean_parts = if parts.len() >= 2
            && parts[0] == OsStr::new("apps")
            && parts[1] == OsStr::new(package_name)
        {
            &parts[2..]
        } else {
            &parts[..]
        };

        if clean_parts.is_empty() {
            continue;
        }

        let warn_if_renamed = |dest: &Path, renamed: bool| {
            if renamed {
                let orig = clean_parts
                    .iter()
                    .map(|c| c.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                warn(&format!(
                    "Warning: Renamed archive entry for host compatibility: \
                     original='{}' -> extracted='{}'",
                    orig,
                    dest.strip_prefix(out_dir).unwrap_or(dest).display(),
                ));
            }
        };

        match entry.header().entry_type() {
            EntryType::Regular => {
                let dest_path = match mapper.resolve_components(clean_parts, out_dir) {
                    Ok((p, renamed)) => {
                        warn_if_renamed(&p, renamed);
                        p
                    }
                    Err(e) => {
                        warn(&format!(
                            "Warning: Skipping tar entry '{}': {:#}",
                            entry_path_display, e
                        ));
                        continue;
                    }
                };
                let mode = entry.header().mode().map_or(0o666, |m| m & 0o777 | 0o600);
                let mut out = OutputFile::create_with_mode(&dest_path, mode)?;
                io::copy(&mut entry, &mut out).with_context(|| {
                    format!("Failed to extract tar entry to '{}'", dest_path.display())
                })?;
                let mtime = entry
                    .header()
                    .mtime()
                    .ok()
                    .and_then(|t| safe_filetime(t, 0));
                out.commit_with_mtime(mtime, warn)?;
            }
            EntryType::Directory => {
                let dest_path = match mapper.resolve_dir_components(clean_parts, out_dir) {
                    Ok((p, renamed)) => {
                        warn_if_renamed(&p, renamed);
                        p
                    }
                    Err(e) => {
                        warn(&format!(
                            "Warning: Skipping tar entry '{}': {:#}",
                            entry_path_display, e
                        ));
                        continue;
                    }
                };
                let mode = entry.header().mode().map_or(0o777, |m| m & 0o777 | 0o700);
                create_dir_with_mode(&dest_path, mode).with_context(|| {
                    format!("Failed to create directory '{}'", dest_path.display())
                })?;
                if let Some(mtime) = entry
                    .header()
                    .mtime()
                    .ok()
                    .and_then(|t| safe_filetime(t, 0))
                {
                    dir_mtimes.push((dest_path, mtime));
                }
            }
            EntryType::Symlink => {
                let link_target_bytes = entry
                    .link_name_bytes()
                    .filter(|b| !b.is_empty())
                    .map(|b| b.into_owned());
                let Some(link_target_bytes) = link_target_bytes else {
                    warn(&format!(
                        "Warning: Skipping symlink '{}' with empty target",
                        entry_path_display
                    ));
                    continue;
                };
                match super::path::validate_posix_path_bytes(&link_target_bytes) {
                    Ok(_) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::ffi::OsStrExt;
                            let dest_path = match mapper.resolve_components(clean_parts, out_dir) {
                                Ok((p, renamed)) => {
                                    warn_if_renamed(&p, renamed);
                                    p
                                }
                                Err(e) => {
                                    warn(&format!(
                                        "Warning: Skipping tar entry '{}': {:#}",
                                        entry_path_display, e
                                    ));
                                    continue;
                                }
                            };
                            let link_target = Path::new(OsStr::from_bytes(&link_target_bytes));
                            let _ = fs::remove_file(&dest_path);
                            let _ = fs::remove_dir_all(&dest_path);
                            if let Some(parent) = dest_path.parent() {
                                fs::create_dir_all(parent).with_context(|| {
                                    format!(
                                        "Failed to create parent directory for '{}'",
                                        dest_path.display()
                                    )
                                })?;
                            }
                            std::os::unix::fs::symlink(link_target, &dest_path).with_context(
                                || {
                                    format!(
                                        "Failed to create symlink '{}' -> '{}'",
                                        dest_path.display(),
                                        link_target.display()
                                    )
                                },
                            )?;
                        }
                    }
                    Err(e) => {
                        warn(&format!(
                            "Warning: Skipping symlink '{}' with unsafe target '{}': {:#}",
                            entry_path_display,
                            String::from_utf8_lossy(&link_target_bytes),
                            e
                        ));
                    }
                }
            }
            _ => {
                warn(&format!(
                    "Warning: Skipping unsupported tar entry type '{:?}' for '{}'",
                    entry.header().entry_type(),
                    entry_path_display
                ));
            }
        }
    }

    dir_mtimes.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));

    for (dir_path, mtime) in dir_mtimes {
        if let Err(e) = set_file_mtime(&dir_path, mtime) {
            warn(&format!(
                "Warning: Failed to set mtime on '{}': {e}",
                dir_path.display()
            ));
        }
    }

    Ok(())
}

/// Creates a directory with the given permission bits on Unix, limited by
/// the umask. An existing directory keeps its permissions.
fn create_dir_with_mode(path: &Path, mode: u32) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    let builder = {
        let mut b = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut b, mode);
        b
    };
    #[cfg(not(unix))]
    let builder = {
        let _ = mode;
        fs::DirBuilder::new()
    };
    match builder.create(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // ── PathMapper::resolve_posix_path unit tests ──────────────────────────

    #[test]
    fn test_resolve_path_normal() {
        let out_dir = PathBuf::from("/tmp/out");
        let mut mapper = PathMapper::new();
        let (result, renamed) = mapper.resolve_posix_path("foo.txt", &out_dir).unwrap();
        assert!(!renamed);
        assert_eq!(result, out_dir.join("foo.txt"));
    }

    #[test]
    fn test_resolve_path_traversal_rejected() {
        let out_dir = PathBuf::from("/tmp/out");
        let mut mapper = PathMapper::new();
        let result = mapper.resolve_posix_path("../../etc/passwd", &out_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_path_absolute_rejected() {
        let out_dir = PathBuf::from("/tmp/out");
        let mut mapper = PathMapper::new();
        let result = mapper.resolve_posix_path("/etc/passwd", &out_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_path_parent_dir_in_middle_rejected() {
        let out_dir = PathBuf::from("/tmp/out");
        let mut mapper = PathMapper::new();
        let result = mapper.resolve_posix_path("good/../evil", &out_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_path_empty_rejected() {
        let out_dir = PathBuf::from("/tmp/out");
        let mut mapper = PathMapper::new();
        let result = mapper.resolve_posix_path("", &out_dir);
        assert!(result.is_err());
    }

    // ── safe_extract_tar integration tests ────────────────────────────────

    /// Builds an in-memory tar archive with the given entries.
    ///
    /// Each entry is a tuple of `(path, contents, entry_type)` where
    /// `entry_type` is `"file"`, `"dir"`, or `"symlink"`. For symlink entries
    /// `contents` should be the link target path as a string.
    fn build_tar(entries: &[(&str, &[u8], &str)]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);
            for &(path, contents, kind) in entries {
                let mut header = tar::Header::new_gnu();
                match kind {
                    "file" => {
                        header.set_size(contents.len() as u64);
                        header.set_mode(0o644);
                        header.set_entry_type(EntryType::Regular);
                        builder
                            .append_data(&mut header, Path::new(path), contents)
                            .unwrap();
                    }
                    "dir" => {
                        header.set_size(0);
                        header.set_mode(0o755);
                        header.set_entry_type(EntryType::Directory);
                        builder
                            .append_data(&mut header, Path::new(path), b"" as &[u8])
                            .unwrap();
                    }
                    "symlink" => {
                        let target = std::str::from_utf8(contents).unwrap();
                        header.set_size(0);
                        header.set_entry_type(EntryType::Symlink);
                        header.set_link_name(Path::new(target)).unwrap();
                        builder
                            .append_data(&mut header, Path::new(path), b"" as &[u8])
                            .unwrap();
                    }
                    _ => panic!("unknown entry kind"),
                }
            }
            builder.finish().unwrap();
        }
        buf
    }

    #[test]
    fn test_safe_extract_tar_normal_file() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        let tar_data = build_tar(&[("apps/com.example/foo.txt", b"hello", "file")]);

        safe_extract_tar(
            tar_data.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();

        let extracted = out_dir.join("foo.txt");
        assert!(extracted.is_file());
        assert_eq!(fs::read_to_string(&extracted).unwrap(), "hello");
    }

    #[test]
    fn test_safe_extract_tar_nested_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        let tar_data = build_tar(&[("apps/com.example/sub/dir/deep.txt", b"nested", "file")]);

        safe_extract_tar(
            tar_data.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();

        let extracted = out_dir.join("sub/dir/deep.txt");
        assert!(extracted.is_file());
        assert_eq!(fs::read_to_string(&extracted).unwrap(), "nested");
    }

    #[test]
    #[cfg(unix)]
    fn test_safe_extract_tar_harmless_symlink_extracted() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        let tar_data = build_tar(&[
            ("apps/com.example/real.txt", b"real", "file"),
            ("apps/com.example/link.txt", b"real.txt", "symlink"),
        ]);

        safe_extract_tar(
            tar_data.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();

        assert!(out_dir.join("real.txt").is_file());
        let link = out_dir.join("link.txt");
        assert!(link.is_symlink());
        assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from("real.txt"));
    }

    #[test]
    fn test_safe_extract_tar_absolute_target_symlink_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        let tar_data = build_tar(&[("apps/com.example/badlink.txt", b"/etc/passwd", "symlink")]);

        safe_extract_tar(
            tar_data.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();

        assert!(!out_dir.join("badlink.txt").exists());
    }

    #[test]
    fn test_safe_extract_tar_parent_dir_target_symlink_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        let tar_data = build_tar(&[(
            "apps/com.example/badlink.txt",
            b"../../etc/passwd",
            "symlink",
        )]);

        safe_extract_tar(
            tar_data.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();

        assert!(!out_dir.join("badlink.txt").exists());
    }

    #[test]
    fn test_safe_extract_tar_directory_created() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        let tar_data = build_tar(&[
            ("apps/com.example/subdir/", b"", "dir"),
            ("apps/com.example/subdir/file.txt", b"inside", "file"),
        ]);

        safe_extract_tar(
            tar_data.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();

        assert!(out_dir.join("subdir").is_dir());
        assert!(out_dir.join("subdir/file.txt").is_file());
    }

    #[test]
    fn test_safe_extract_tar_file_overwrites_existing_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");

        // First pass: extract a directory at "foo"
        let tar_data1 = build_tar(&[
            ("apps/com.example/foo/", b"", "dir"),
            ("apps/com.example/foo/inside.txt", b"first", "file"),
        ]);
        safe_extract_tar(
            tar_data1.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();
        assert!(out_dir.join("foo").is_dir());
        assert_eq!(
            fs::read_to_string(out_dir.join("foo/inside.txt")).unwrap(),
            "first"
        );

        // Second pass: extract a regular file named "foo" — should remove the dir
        let tar_data2 = build_tar(&[("apps/com.example/foo", b"replaced", "file")]);
        safe_extract_tar(
            tar_data2.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();
        assert!(out_dir.join("foo").is_file());
        assert_eq!(fs::read_to_string(out_dir.join("foo")).unwrap(), "replaced");
    }

    #[test]
    #[cfg(unix)]
    fn test_safe_extract_tar_applies_modes() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");

        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);
            let mut append = |path: &str, entry_type: EntryType, mode: u32| {
                let mut header = tar::Header::new_gnu();
                header.set_size(0);
                header.set_entry_type(entry_type);
                header.set_mode(mode);
                builder
                    .append_data(&mut header, Path::new(path), b"" as &[u8])
                    .unwrap();
            };
            append("apps/com.example/private/", EntryType::Directory, 0o700);
            append("apps/com.example/private/file", EntryType::Regular, 0o600);
            append("apps/com.example/no_access", EntryType::Regular, 0o000);
            append("apps/com.example/setuid", EntryType::Regular, 0o4600);
            builder.finish().unwrap();
        }

        safe_extract_tar(
            buf.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();

        let mode = |path: &str| {
            fs::metadata(out_dir.join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("private"), 0o700);
        assert_eq!(mode("private/file"), 0o600);
        assert_eq!(mode("no_access"), 0o600);
        assert_eq!(mode("setuid"), 0o600);
    }

    #[test]
    fn test_safe_extract_tar_preserves_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");

        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);

            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_size(5);
            file_hdr.set_entry_type(EntryType::Regular);
            file_hdr.set_mtime(1_620_000_000);
            builder
                .append_data(
                    &mut file_hdr,
                    Path::new("apps/com.example/hello.txt"),
                    b"hello" as &[u8],
                )
                .unwrap();

            let mut dir_hdr = tar::Header::new_gnu();
            dir_hdr.set_size(0);
            dir_hdr.set_entry_type(EntryType::Directory);
            dir_hdr.set_mtime(1_620_000_001);
            builder
                .append_data(
                    &mut dir_hdr,
                    Path::new("apps/com.example/mydir/"),
                    b"" as &[u8],
                )
                .unwrap();

            builder.finish().unwrap();
        }

        safe_extract_tar(
            buf.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();

        let file_meta = fs::metadata(out_dir.join("hello.txt")).unwrap();
        assert_eq!(
            FileTime::from_last_modification_time(&file_meta).unix_seconds(),
            1_620_000_000
        );

        let dir_meta = fs::metadata(out_dir.join("mydir")).unwrap();
        assert_eq!(
            FileTime::from_last_modification_time(&dir_meta).unix_seconds(),
            1_620_000_001
        );
    }

    #[test]
    fn test_safe_extract_tar_renames_case_and_unicode_clashes() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        let tar_data = build_tar(&[
            ("apps/com.example/Foo.txt", b"upper", "file"),
            ("apps/com.example/foo.txt", b"lower", "file"),
            ("apps/com.example/caf\u{00E9}.txt", b"nfc", "file"),
            ("apps/com.example/cafe\u{0301}.txt", b"nfd", "file"),
        ]);

        let warnings = std::cell::RefCell::new(Vec::new());
        let fs_props = FsProperties {
            case_insensitive: true,
            unicode_normalizing: true,
        };
        safe_extract_tar(
            tar_data.as_slice(),
            &out_dir,
            "com.example",
            fs_props,
            &|w| warnings.borrow_mut().push(w.to_string()),
        )
        .unwrap();

        assert_eq!(fs::read(out_dir.join("Foo.txt")).unwrap(), b"upper");
        assert_eq!(fs::read(out_dir.join("foo (2).txt")).unwrap(), b"lower");
        assert_eq!(fs::read(out_dir.join("caf\u{00E9}.txt")).unwrap(), b"nfc");
        assert_eq!(
            fs::read(out_dir.join("cafe\u{0301} (2).txt")).unwrap(),
            b"nfd"
        );
        assert_eq!(warnings.borrow().len(), 2);
    }

    #[test]
    fn test_safe_extract_tar_prefix_and_traversal_edge_cases() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");

        // Manually write raw header bytes for a traversal entry since
        // tar::Builder rejects ".." in paths.
        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(2);
            hdr.set_mode(0o644);
            hdr.set_entry_type(EntryType::Regular);
            builder
                .append_data(&mut hdr, Path::new("./apps/com.example/ok.txt"), &b"ok"[..])
                .unwrap();

            let mut bad_hdr = tar::Header::new_gnu();
            let bad_name = b"apps/com.example/../escape.txt";
            bad_hdr.as_gnu_mut().unwrap().name[..bad_name.len()].copy_from_slice(bad_name);
            bad_hdr.set_size(3);
            bad_hdr.set_mode(0o644);
            bad_hdr.set_entry_type(EntryType::Regular);
            bad_hdr.set_cksum();
            builder.append(&bad_hdr, &b"bad"[..]).unwrap();

            builder.finish().unwrap();
        }

        let warnings = std::cell::RefCell::new(Vec::new());
        safe_extract_tar(
            buf.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|w| warnings.borrow_mut().push(w.to_string()),
        )
        .unwrap();

        assert_eq!(fs::read(out_dir.join("ok.txt")).unwrap(), b"ok");
        assert!(!out_dir.join("escape.txt").exists());
        assert_eq!(warnings.borrow().len(), 1);
    }

    #[test]
    fn test_safe_extract_tar_skipped_entry_does_not_reserve_path() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");

        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);

            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_size(0);
            link_hdr.set_entry_type(EntryType::Link);
            link_hdr
                .set_link_name("apps/com.example/other.txt")
                .unwrap();
            builder
                .append_data(&mut link_hdr, Path::new("apps/com.example/a.txt"), &b""[..])
                .unwrap();

            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_size(4);
            file_hdr.set_mode(0o644);
            file_hdr.set_entry_type(EntryType::Regular);
            builder
                .append_data(
                    &mut file_hdr,
                    Path::new("apps/com.example/a.txt"),
                    &b"real"[..],
                )
                .unwrap();

            builder.finish().unwrap();
        }

        safe_extract_tar(
            buf.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();

        assert_eq!(fs::read(out_dir.join("a.txt")).unwrap(), b"real");
        assert!(!out_dir.join("a (2).txt").exists());
    }

    #[test]
    fn test_safe_extract_tar_dir_file_and_duplicate_dir_collisions() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        let tar_data = build_tar(&[
            ("apps/com.example/Dir/", b"", "dir"),
            ("apps/com.example/dir/", b"", "dir"),
            ("apps/com.example/dir/in_dir.txt", b"inside", "file"),
            ("apps/com.example/sub/child.txt", b"child", "file"),
            ("apps/com.example/sub", b"clashing-file", "file"),
            ("apps/com.example/leaf", b"leaf-first", "file"),
            ("apps/com.example/leaf/", b"", "dir"),
            ("apps/com.example/leaf/under.txt", b"under-leaf", "file"),
        ]);

        let fs_props = FsProperties {
            case_insensitive: true,
            unicode_normalizing: false,
        };
        safe_extract_tar(
            tar_data.as_slice(),
            &out_dir,
            "com.example",
            fs_props,
            &|_| {},
        )
        .unwrap();

        assert!(!out_dir.join("dir (2)").exists());
        assert_eq!(
            fs::read(out_dir.join("Dir").join("in_dir.txt")).unwrap(),
            b"inside"
        );
        assert_eq!(
            fs::read(out_dir.join("sub").join("child.txt")).unwrap(),
            b"child"
        );
        assert_eq!(fs::read(out_dir.join("sub (2)")).unwrap(), b"clashing-file");
        assert_eq!(fs::read(out_dir.join("leaf")).unwrap(), b"leaf-first");
        assert_eq!(
            fs::read(out_dir.join("leaf (2)").join("under.txt")).unwrap(),
            b"under-leaf"
        );
    }

    #[test]
    fn test_safe_extract_tar_extreme_mtime_does_not_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");

        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(2);
            hdr.set_mode(0o644);
            hdr.set_entry_type(EntryType::Regular);
            hdr.set_mtime(i64::MIN as u64);
            builder
                .append_data(&mut hdr, Path::new("apps/com.example/hi.txt"), &b"hi"[..])
                .unwrap();
            builder.finish().unwrap();
        }

        safe_extract_tar(
            buf.as_slice(),
            &out_dir,
            "com.example",
            FsProperties::platform_default(),
            &|_| {},
        )
        .unwrap();
        assert_eq!(fs::read(out_dir.join("hi.txt")).unwrap(), b"hi");
    }
}
