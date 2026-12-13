use anyhow::{Context, Result};
use filetime::FileTime;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tempfile::NamedTempFile;

/// Builds a [`FileTime`] if `(secs, nanos)` is a positive Unix timestamp that
/// fits in `i64` and the host platform's [`SystemTime`] range.
pub fn safe_filetime(secs: u64, nanos: u32) -> Option<FileTime> {
    if secs == 0 && nanos == 0 {
        return None;
    }
    let secs_i64 = i64::try_from(secs).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos))?;
    Some(FileTime::from_unix_time(secs_i64, nanos))
}

/// An output file that only appears under its final name once complete.
///
/// Data is written to a hidden temporary file in the target folder, which
/// [`OutputFile::commit`] renames to the final name. If the output file is
/// dropped without being committed, the temporary file is removed and an
/// existing file at the final path is left untouched.
pub struct OutputFile {
    tmp: NamedTempFile,
    path: PathBuf,
}

impl OutputFile {
    /// Creates the temporary file for `path`, creating its parent folders.
    pub fn create(path: &Path) -> Result<Self> {
        Self::create_with_mode(path, 0o666)
    }

    /// Like [`OutputFile::create`], with the given permission bits on Unix.
    /// As for any new file, the umask applies. Ignored on other platforms.
    pub fn create_with_mode(path: &Path, mode: u32) -> Result<Self> {
        let dir = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create folder '{}'", dir.display()))?;

        let mut builder = tempfile::Builder::new();
        builder.prefix(".seednaut-").suffix(".part");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(mode));
        }
        #[cfg(not(unix))]
        let _ = mode;
        let tmp = builder
            .tempfile_in(dir)
            .with_context(|| format!("Failed to create a file in '{}'", dir.display()))?;

        Ok(Self {
            tmp,
            path: path.to_path_buf(),
        })
    }

    /// Moves the file to its final name, replacing an existing file or folder there.
    pub fn commit(self) -> Result<()> {
        self.commit_with_mtime(None, &|_| {})
    }

    /// Sets the modification time (best-effort; warns via `warn` on failure),
    /// then moves the file to its final name, replacing an existing file or folder.
    pub fn commit_with_mtime(self, mtime: Option<FileTime>, warn: &dyn Fn(&str)) -> Result<()> {
        let path = &self.path;
        if let Some(mtime) = mtime
            && let Err(e) = filetime::set_file_handle_times(self.tmp.as_file(), None, Some(mtime))
        {
            warn(&format!(
                "Warning: Failed to set mtime on '{}': {e}",
                path.display()
            ));
        }
        if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir()) {
            fs::remove_dir_all(path).with_context(|| {
                format!(
                    "Failed to remove existing folder to make room for '{}'",
                    path.display()
                )
            })?;
        }
        self.tmp
            .persist(path)
            .map_err(|e| e.error)
            .with_context(|| format!("Failed to write '{}'", path.display()))?;
        Ok(())
    }
}

impl Write for OutputFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tmp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tmp.flush()
    }
}

/// Writes `contents` to `path` through an [`OutputFile`].
pub fn write(path: &Path, contents: &[u8]) -> Result<()> {
    let mut file = OutputFile::create(path)?;
    file.write_all(contents)
        .with_context(|| format!("Failed to write '{}'", path.display()))?;
    file.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn appears_only_after_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("sub/out.txt");

        let mut file = OutputFile::create(&path).unwrap();
        file.write_all(b"new").unwrap();
        assert!(!path.exists());

        file.commit_with_mtime(Some(FileTime::from_unix_time(1_620_000_000, 0)), &|_| {})
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(
            FileTime::from_last_modification_time(&meta).unix_seconds(),
            1_620_000_000
        );
        assert_eq!(entries(&tmp.path().join("sub")), ["out.txt"]);
    }

    #[test]
    fn dropping_keeps_existing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out.txt");
        fs::write(&path, b"old").unwrap();

        let mut file = OutputFile::create(&path).unwrap();
        file.write_all(b"partial").unwrap();
        drop(file);

        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(entries(tmp.path()), ["out.txt"]);
    }

    #[test]
    fn commit_replaces_existing_file_and_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let file_path = tmp.path().join("file");
        let dir_path = tmp.path().join("dir");
        fs::write(&file_path, b"old").unwrap();
        fs::create_dir_all(dir_path.join("inside")).unwrap();

        write(&file_path, b"new file").unwrap();
        write(&dir_path, b"new dir").unwrap();

        assert_eq!(fs::read(&file_path).unwrap(), b"new file");
        assert_eq!(fs::read(&dir_path).unwrap(), b"new dir");
    }

    #[test]
    #[cfg(unix)]
    fn mode_is_limited_by_umask() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("private");

        let file = OutputFile::create_with_mode(&path, 0o600).unwrap();
        file.commit().unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn safe_filetime_rejects_zero_and_out_of_range() {
        assert_eq!(safe_filetime(0, 0), None);
        assert_eq!(safe_filetime(i64::MIN as u64, 0), None);
        assert_eq!(safe_filetime(u64::MAX, 0), None);
        let valid = safe_filetime(1_620_000_000, 500_000_000).unwrap();
        assert_eq!(valid.unix_seconds(), 1_620_000_000);
        assert_eq!(valid.nanoseconds(), 500_000_000);
    }
}
