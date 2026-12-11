use anyhow::{Result, bail};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Case and Unicode normalization sensitivity of a target filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsProperties {
    pub case_insensitive: bool,
    pub unicode_normalizing: bool,
}

impl FsProperties {
    pub const fn platform_default() -> Self {
        Self {
            case_insensitive: cfg!(any(windows, target_os = "macos")),
            unicode_normalizing: cfg!(target_os = "macos"),
        }
    }

    /// Probes `dir` for case-insensitivity and Unicode normalization
    /// insensitivity, falling back to [`Self::platform_default`] if a probe
    /// cannot be created.
    pub fn probe(dir: &Path) -> Self {
        let default = Self::platform_default();
        let case_insensitive = probe_alias(dir, ".seednaut-probe-a-", ".seednaut-probe-A-")
            .unwrap_or(default.case_insensitive);
        let unicode_normalizing = probe_alias(
            dir,
            ".seednaut-probe-e\u{0301}-",
            ".seednaut-probe-\u{00E9}-",
        )
        .unwrap_or(default.unicode_normalizing);
        Self {
            case_insensitive,
            unicode_normalizing,
        }
    }
}

fn probe_alias(dir: &Path, prefix: &str, alt_prefix: &str) -> io::Result<bool> {
    let tmp = tempfile::Builder::new().prefix(prefix).tempfile_in(dir)?;
    let name = tmp
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::other("non-UTF-8 probe filename"))?;
    let suffix = name
        .strip_prefix(prefix)
        .ok_or_else(|| io::Error::other("unexpected probe filename"))?;
    let alt_path = dir.join(format!("{alt_prefix}{suffix}"));
    match fs::symlink_metadata(&alt_path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Splits a POSIX relative path on `/` and returns its validated components.
///
/// Accepts `""`, `"."`, and `"./"` as empty component lists while rejecting
/// leading `/`, `..` components, and NUL bytes.
pub fn validate_optional_relative_components(rel: &str) -> Result<Vec<String>> {
    if rel.contains('\0') {
        bail!("Unsafe NUL byte in path '{rel}'");
    }
    if rel.starts_with('/') {
        bail!("Unsafe absolute path '{rel}'");
    }

    let mut parts = Vec::new();
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => bail!("Unsafe path component '..' in '{rel}'"),
            _ => parts.push(part.to_string()),
        }
    }

    Ok(parts)
}

/// Splits a non-empty POSIX relative path on `/` and returns its validated
/// components.
#[cfg(test)]
pub fn validate_relative_components(rel: &str) -> Result<Vec<String>> {
    let parts = validate_optional_relative_components(rel)?;
    if parts.is_empty() {
        bail!("Path '{rel}' resolved to empty relative path");
    }
    Ok(parts)
}

/// Splits raw POSIX path bytes on `/` and returns validated components.
///
/// Accepts empty or dot-only paths (`b""`, `b"."`, `b"./"`) as an empty list
/// while rejecting leading `/`, `..`, and NUL bytes. On non-Unix platforms,
/// components must be valid UTF-8.
pub fn validate_optional_posix_path_bytes(raw: &[u8]) -> Result<Vec<OsString>> {
    let display = String::from_utf8_lossy(raw);
    if raw.contains(&0) {
        bail!("Unsafe NUL byte in path '{display}'");
    }
    if raw.starts_with(b"/") {
        bail!("Unsafe absolute path '{display}'");
    }

    let mut parts = Vec::new();
    for part in raw.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => bail!("Unsafe path component '..' in '{display}'"),
            _ => parts.push(bytes_to_os_string(part)?),
        }
    }

    Ok(parts)
}

/// Splits non-empty raw POSIX path bytes on `/` and returns validated
/// components.
pub fn validate_posix_path_bytes(raw: &[u8]) -> Result<Vec<OsString>> {
    let parts = validate_optional_posix_path_bytes(raw)?;
    if parts.is_empty() {
        let display = String::from_utf8_lossy(raw);
        bail!("Path '{display}' resolved to empty relative path");
    }
    Ok(parts)
}

fn bytes_to_os_string(bytes: &[u8]) -> Result<OsString> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(OsStr::from_bytes(bytes).to_os_string())
    }
    #[cfg(not(unix))]
    {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| anyhow::anyhow!("Path component is not valid UTF-8"))?;
        Ok(OsString::from(s))
    }
}

/// Validates that `name` is a single safe POSIX filename component.
///
/// Rejects empty strings, `.`, `..`, `/`, and NUL bytes.
pub fn validate_single_component(name: &str) -> Result<()> {
    if name.contains('/') {
        bail!("Name must not contain path separators: '{name}'");
    }
    if name.contains('\0') {
        bail!("Name must not contain NUL bytes: '{name}'");
    }
    if name.is_empty() || name == "." || name == ".." {
        bail!("Name is not a single safe filename component: '{name}'");
    }
    Ok(())
}

/// Formats a file-snapshot entry's `(volume, path, name)` as a `/`-separated
/// display path, omitting an empty volume or dot-only parent path.
pub fn format_snapshot_file_path(volume: &str, path: &str, name: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !volume.is_empty() {
        parts.push(volume.to_string());
    }
    if !path.is_empty() {
        match validate_optional_relative_components(path) {
            Ok(parent) => parts.extend(parent),
            Err(_) => parts.push(path.to_string()),
        }
    }
    parts.push(name.to_string());
    parts.join("/")
}

#[cfg(any(windows, test))]
const HOST_INVALID_CHARS: &[char] = &['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

#[cfg(any(windows, test))]
const DOS_RESERVED: &[&str] = &[
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{00B9}",
    "COM\u{00B2}",
    "COM\u{00B3}",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{00B9}",
    "LPT\u{00B2}",
    "LPT\u{00B3}",
];

/// Normalizes a single path component for the host filesystem.
///
/// On Windows this percent-encodes `%` itself (as `%25`, so mapping stays
/// reversible), invalid characters (`< > : " / \\ | ? *`), control characters
/// (`\x00..\x1F`), trailing dots/spaces, and reserved DOS device names. On Unix
/// this is the identity function.
pub fn normalize_component(component: &OsStr) -> OsString {
    #[cfg(not(windows))]
    {
        component.to_os_string()
    }

    #[cfg(windows)]
    {
        normalize_component_windows(component)
    }
}

#[cfg(any(windows, test))]
fn normalize_component_windows(component: &OsStr) -> OsString {
    let mut s = component.to_string_lossy().into_owned();

    // 1. Encode invalid/control characters.  % is encoded first (as %25)
    //    so that a literal "%3A" in the archive does not collide with a
    //    ":" encoded as "%3A".
    let mut encoded = String::with_capacity(s.len());
    for ch in s.chars() {
        if (ch as u32) < 0x20 || ch == '%' || HOST_INVALID_CHARS.contains(&ch) {
            push_percent_encoded(&mut encoded, ch);
        } else {
            encoded.push(ch);
        }
    }
    s = encoded;

    // 2. Trailing dots/spaces — iterate backward so "foo. ." stays correct
    let mut trailing = String::new();
    while s.ends_with(['.', ' ']) {
        let ch = s.pop().unwrap();
        let mut enc = String::new();
        push_percent_encoded(&mut enc, ch);
        trailing.insert_str(0, &enc);
    }
    s.push_str(&trailing);

    // 3. Reserved DOS names (case-insensitive; with or without extension,
    //    ignoring spaces right before the first dot)
    let stem = s.split('.').next().unwrap_or(&s).trim_end_matches(' ');
    let upper = stem.to_uppercase();
    if DOS_RESERVED.contains(&upper.as_str()) {
        let first = s.remove(0);
        let mut enc = String::new();
        push_percent_encoded(&mut enc, first);
        s.insert_str(0, &enc);
    }

    OsString::from(s)
}

#[cfg(any(windows, test))]
fn push_percent_encoded(out: &mut String, ch: char) {
    use std::fmt::Write;
    let mut buf = [0u8; 4];
    for byte in ch.encode_utf8(&mut buf).as_bytes() {
        write!(out, "%{byte:02X}").unwrap();
    }
}

fn fold_component(component: &OsStr, fs: FsProperties) -> OsString {
    if !fs.case_insensitive && !fs.unicode_normalizing {
        return component.to_os_string();
    }
    let mut s = component.to_string_lossy().into_owned();
    if fs.case_insensitive {
        s = s.to_lowercase();
    }
    if fs.unicode_normalizing {
        s = s.nfc().collect();
    }
    OsString::from(s)
}

fn collision_key(components: &[OsString], fs: FsProperties) -> Vec<OsString> {
    components.iter().map(|c| fold_component(c, fs)).collect()
}

fn join_components(out_dir: &Path, components: &[OsString]) -> PathBuf {
    let mut dest = out_dir.to_path_buf();
    for c in components {
        dest.push(c);
    }
    dest
}

#[derive(Debug, Clone)]
enum EntryKind {
    Dir(Vec<OsString>),
    Leaf,
}

/// Tracks archive-internal output path collisions and resolves them
/// deterministically according to the target filesystem's behavior.
///
/// Tracks directories separately from leaves (files and symlinks) and reserves
/// ancestor directory prefixes so files and directories do not clobber each
/// other.
pub struct PathMapper {
    fs: FsProperties,
    used_paths: HashMap<Vec<OsString>, EntryKind>,
    dir_renames: HashMap<Vec<OsString>, Vec<OsString>>,
}

impl Default for PathMapper {
    fn default() -> Self {
        Self::new()
    }
}

impl PathMapper {
    pub fn new() -> Self {
        Self::with_fs(FsProperties::platform_default())
    }

    pub fn with_fs(fs: FsProperties) -> Self {
        Self {
            fs,
            used_paths: HashMap::new(),
            dir_renames: HashMap::new(),
        }
    }

    /// Reserves all strict ancestor directories of `components` so a leaf
    /// entry at the same path is renamed instead of renaming the directory.
    pub fn reserve_parent_dirs<S: AsRef<OsStr>>(&mut self, components: &[S]) {
        if components.len() <= 1 {
            return;
        }
        let parents: Vec<OsString> = components[..components.len() - 1]
            .iter()
            .map(|c| normalize_component(c.as_ref()))
            .collect();
        let _ = self.resolve_dir_prefix(&parents);
    }

    /// Resolves a directory entry's pre-validated components against `out_dir`.
    ///
    /// Reuses an existing directory at the same key without renaming. If a
    /// leaf already occupies the path (or an ancestor), the directory is
    /// renamed with ` (2)`, ` (3)`, etc., and descendants follow the rename.
    pub fn resolve_dir_components<S: AsRef<OsStr>>(
        &mut self,
        components: &[S],
        out_dir: &Path,
    ) -> Result<(PathBuf, bool)> {
        if components.is_empty() {
            bail!("Path resolved to empty relative path");
        }
        let normalized: Vec<OsString> = components
            .iter()
            .map(|c| normalize_component(c.as_ref()))
            .collect();
        let norm_changed = components
            .iter()
            .zip(&normalized)
            .any(|(raw, norm)| raw.as_ref() != norm.as_os_str());
        let (resolved, renamed) = self.resolve_dir_prefix(&normalized);
        Ok((join_components(out_dir, &resolved), renamed || norm_changed))
    }

    /// Normalizes pre-validated leaf (file or symlink) components for the host
    /// filesystem and resolves collisions against `out_dir` with ` (2)`, ` (3)`,
    /// etc. suffixes.
    ///
    /// Returns `(dest_path, was_renamed)`.
    pub fn resolve_components<S: AsRef<OsStr>>(
        &mut self,
        components: &[S],
        out_dir: &Path,
    ) -> Result<(PathBuf, bool)> {
        if components.is_empty() {
            bail!("Path resolved to empty relative path");
        }
        let normalized: Vec<OsString> = components
            .iter()
            .map(|c| normalize_component(c.as_ref()))
            .collect();
        let norm_changed = components
            .iter()
            .zip(&normalized)
            .any(|(raw, norm)| raw.as_ref() != norm.as_os_str());

        let (mut resolved, renamed) = self.resolve_dir_prefix(&normalized[..normalized.len() - 1]);
        resolved.push(normalized.last().unwrap().clone());

        let key = collision_key(&resolved, self.fs);
        if self.used_paths.contains_key(&key) {
            let unique = uniquify_components(&resolved, self.fs, &self.used_paths);
            self.used_paths
                .insert(collision_key(&unique, self.fs), EntryKind::Leaf);
            Ok((join_components(out_dir, &unique), true))
        } else {
            self.used_paths.insert(key, EntryKind::Leaf);
            Ok((join_components(out_dir, &resolved), renamed || norm_changed))
        }
    }

    fn resolve_dir_prefix(&mut self, normalized_dirs: &[OsString]) -> (Vec<OsString>, bool) {
        let mut resolved = Vec::with_capacity(normalized_dirs.len());
        let mut renamed = false;

        for comp in normalized_dirs {
            let mut candidate = resolved.clone();
            candidate.push(comp.clone());
            let key = collision_key(&candidate, self.fs);

            if let Some(remapped) = self.dir_renames.get(&key) {
                resolved = remapped.clone();
                renamed = true;
                continue;
            }

            match self.used_paths.get(&key) {
                Some(EntryKind::Dir(canonical)) => {
                    resolved = canonical.clone();
                }
                Some(EntryKind::Leaf) => {
                    let unique = uniquify_components(&candidate, self.fs, &self.used_paths);
                    let unique_key = collision_key(&unique, self.fs);
                    self.used_paths
                        .insert(unique_key, EntryKind::Dir(unique.clone()));
                    self.dir_renames.insert(key, unique.clone());
                    resolved = unique;
                    renamed = true;
                }
                None => {
                    self.used_paths
                        .insert(key, EntryKind::Dir(candidate.clone()));
                    resolved = candidate;
                }
            }
        }

        (resolved, renamed)
    }

    /// Validates a POSIX `/`-separated relative path and resolves it against
    /// `out_dir`.
    #[cfg(test)]
    pub fn resolve_posix_path(&mut self, rel: &str, out_dir: &Path) -> Result<(PathBuf, bool)> {
        let components = validate_relative_components(rel)?;
        self.resolve_components(&components, out_dir)
    }
}

fn uniquify_components(
    normalized: &[OsString],
    fs: FsProperties,
    used: &HashMap<Vec<OsString>, EntryKind>,
) -> Vec<OsString> {
    let parent = &normalized[..normalized.len() - 1];
    let file_name = Path::new(normalized.last().unwrap());
    let stem = file_name.file_stem().unwrap_or(file_name.as_os_str());
    let ext = file_name.extension();

    for n in 2u32.. {
        let mut candidate_name = OsString::with_capacity(stem.len() + 16);
        candidate_name.push(stem);
        candidate_name.push(format!(" ({n})"));
        if let Some(e) = ext {
            candidate_name.push(".");
            candidate_name.push(e);
        }
        let mut candidate = parent.to_vec();
        candidate.push(candidate_name);
        let key = collision_key(&candidate, fs);
        if !used.contains_key(&key) {
            return candidate;
        }
    }
    unreachable!();
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASE_SENSITIVE: FsProperties = FsProperties {
        case_insensitive: false,
        unicode_normalizing: false,
    };
    const CASE_INSENSITIVE: FsProperties = FsProperties {
        case_insensitive: true,
        unicode_normalizing: false,
    };
    const UNICODE_NORMALIZING: FsProperties = FsProperties {
        case_insensitive: false,
        unicode_normalizing: true,
    };
    const CASE_AND_UNICODE: FsProperties = FsProperties {
        case_insensitive: true,
        unicode_normalizing: true,
    };

    #[test]
    fn test_validate_relative_components_normal() {
        assert_eq!(
            validate_relative_components("foo/bar/baz.txt").unwrap(),
            vec!["foo", "bar", "baz.txt"]
        );
        assert_eq!(
            validate_relative_components("./DCIM/Camera/").unwrap(),
            vec!["DCIM", "Camera"]
        );
        assert_eq!(
            validate_relative_components("a:b/c\\d.txt").unwrap(),
            vec!["a:b", "c\\d.txt"]
        );
        assert_eq!(
            validate_optional_relative_components("").unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            validate_optional_relative_components(".").unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            validate_optional_relative_components("./.").unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn test_validate_relative_components_rejects_unsafe() {
        assert!(validate_relative_components("/etc/passwd").is_err());
        assert!(validate_relative_components("../escape").is_err());
        assert!(validate_relative_components("good/../evil").is_err());
        assert!(validate_relative_components("").is_err());
        assert!(validate_relative_components(".").is_err());
        assert!(validate_relative_components("foo/bar\0baz").is_err());
        assert!(validate_optional_relative_components("/").is_err());
        assert!(validate_optional_relative_components("/.").is_err());
        assert!(validate_optional_relative_components(".\0").is_err());
    }

    #[test]
    fn test_validate_posix_path_bytes() {
        assert_eq!(
            validate_posix_path_bytes(b"./foo//bar/baz\\qux").unwrap(),
            vec![
                OsString::from("foo"),
                OsString::from("bar"),
                OsString::from("baz\\qux")
            ]
        );
        assert!(validate_optional_posix_path_bytes(b"").unwrap().is_empty());
        assert!(
            validate_optional_posix_path_bytes(b"./")
                .unwrap()
                .is_empty()
        );
        assert!(validate_posix_path_bytes(b"").is_err());
        assert!(validate_posix_path_bytes(b".").is_err());
        assert!(validate_posix_path_bytes(b"/abs").is_err());
        assert!(validate_posix_path_bytes(b"a/../b").is_err());
        assert!(validate_posix_path_bytes(b"a/b\0c").is_err());

        let non_utf8 = b"dir/bad\xffname.txt";
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let parts = validate_posix_path_bytes(non_utf8).unwrap();
            assert_eq!(
                parts,
                vec![OsStr::new("dir"), OsStr::from_bytes(b"bad\xffname.txt")]
            );
        }
        #[cfg(not(unix))]
        assert!(validate_posix_path_bytes(non_utf8).is_err());
    }

    #[test]
    fn test_validate_single_component_valid() {
        assert!(validate_single_component("com.example.app").is_ok());
        assert!(validate_single_component("BASE_SPLIT").is_ok());
        assert!(validate_single_component("config.armeabi_v7a").is_ok());
        assert!(validate_single_component("a:b.txt").is_ok());
        assert!(validate_single_component("foo\\bar").is_ok());
    }

    #[test]
    fn test_validate_single_component_invalid() {
        assert!(validate_single_component("").is_err());
        assert!(validate_single_component(".").is_err());
        assert!(validate_single_component("..").is_err());
        assert!(validate_single_component("/etc/passwd").is_err());
        assert!(validate_single_component("foo/bar").is_err());
        assert!(validate_single_component("foo\0bar").is_err());
    }

    #[test]
    fn test_format_snapshot_file_path() {
        assert_eq!(
            format_snapshot_file_path("", "DCIM/Camera", "IMG_0001.jpg"),
            "DCIM/Camera/IMG_0001.jpg"
        );
        assert_eq!(format_snapshot_file_path("", ".", "root.txt"), "root.txt");
        assert_eq!(
            format_snapshot_file_path("", "./DCIM/", "IMG_0001.jpg"),
            "DCIM/IMG_0001.jpg"
        );
        assert_eq!(
            format_snapshot_file_path("1a2b-3c4d", "DCIM/Camera", "IMG_0001.jpg"),
            "1a2b-3c4d/DCIM/Camera/IMG_0001.jpg"
        );
        assert_eq!(
            format_snapshot_file_path("", "Notes", "\\foo.txt"),
            "Notes/\\foo.txt"
        );
        assert_eq!(
            format_snapshot_file_path("", "Notes", "C:\\foo.txt"),
            "Notes/C:\\foo.txt"
        );
        assert_eq!(
            format_snapshot_file_path("../escape", "DCIM", "evil.jpg"),
            "../escape/DCIM/evil.jpg"
        );
    }

    #[test]
    fn test_normalize_component_windows_special_chars_and_percent() {
        assert_eq!(
            normalize_component_windows(OsStr::new("foo:bar")),
            "foo%3Abar"
        );
        assert_eq!(
            normalize_component_windows(OsStr::new("foo\\bar")),
            "foo%5Cbar"
        );
        assert_eq!(
            normalize_component_windows(OsStr::new("a<b>\"|?*c")),
            "a%3Cb%3E%22%7C%3F%2Ac"
        );
        assert_eq!(
            normalize_component_windows(OsStr::new("a\x01\tb")),
            "a%01%09b"
        );
        assert_eq!(normalize_component_windows(OsStr::new("foo.")), "foo%2E");
        assert_eq!(normalize_component_windows(OsStr::new("foo ")), "foo%20");
        assert_eq!(
            normalize_component_windows(OsStr::new("foo. .")),
            "foo%2E%20%2E"
        );
        assert_eq!(
            normalize_component_windows(OsStr::new("foo%3Abar")),
            "foo%253Abar"
        );
        assert_eq!(
            normalize_component_windows(OsStr::new("normal_file.txt")),
            "normal_file.txt"
        );
        assert_eq!(normalize_component_windows(OsStr::new("café")), "café");
    }

    #[test]
    fn test_normalize_component_windows_reserved_names() {
        for name in [
            "CON",
            "CON.txt",
            "CON..txt",
            "CON .txt",
            "con  .txt",
            "prn.log",
            "Aux",
            "nul.dat",
            "CONIN$",
            "CONIN$.log",
            "CONOUT$",
            "conout$ .txt",
            "COM1",
            "com9.txt",
            "COM\u{00B9}",
            "COM\u{00B2}.txt",
            "com\u{00B3} .txt",
            "LPT1",
            "lpt9",
            "LPT\u{00B9}",
            "LPT\u{00B2}",
            "lpt\u{00B3}.dat",
        ] {
            let result = normalize_component_windows(OsStr::new(name));
            let s = result.to_str().unwrap();
            assert!(
                s.starts_with('%'),
                "expected reserved name '{name}' to be percent-encoded, got '{s}'"
            );
        }
        assert_eq!(normalize_component_windows(OsStr::new("CON.")), "CON%2E");
        assert_eq!(normalize_component_windows(OsStr::new("CON ")), "CON%20");
        assert_eq!(
            normalize_component_windows(OsStr::new("CONSOLE.txt")),
            "CONSOLE.txt"
        );
        assert_eq!(normalize_component_windows(OsStr::new("COM10")), "COM10");
    }

    #[test]
    fn test_normalize_component_host() {
        let result = normalize_component(OsStr::new("foo:bar"));
        #[cfg(windows)]
        assert_eq!(result, "foo%3Abar");
        #[cfg(not(windows))]
        assert_eq!(result, "foo:bar");
    }

    #[test]
    fn test_path_mapper_collision() {
        let tmp = Path::new("/tmp");
        let mut m = PathMapper::with_fs(CASE_SENSITIVE);
        let (p1, renamed1) = m.resolve_posix_path("foo.txt", tmp).unwrap();
        assert!(!renamed1);
        let (p2, renamed2) = m.resolve_posix_path("foo.txt", tmp).unwrap();
        assert!(renamed2);
        assert_ne!(p1, p2);
        assert_eq!(p2, tmp.join("foo (2).txt"));
    }

    #[test]
    fn test_path_mapper_uniquify_edge_cases() {
        let tmp = Path::new("/tmp");
        let mut m = PathMapper::with_fs(CASE_SENSITIVE);

        assert!(!m.resolve_posix_path("README", tmp).unwrap().1);
        assert_eq!(
            m.resolve_posix_path("README", tmp).unwrap(),
            (tmp.join("README (2)"), true)
        );

        assert!(!m.resolve_posix_path(".gitignore", tmp).unwrap().1);
        assert_eq!(
            m.resolve_posix_path(".gitignore", tmp).unwrap(),
            (tmp.join(".gitignore (2)"), true)
        );

        // Existing "(2)" causes the next duplicate to skip to "(3)".
        assert!(!m.resolve_posix_path("a (2).txt", tmp).unwrap().1);
        assert!(!m.resolve_posix_path("a.txt", tmp).unwrap().1);
        assert_eq!(
            m.resolve_posix_path("a.txt", tmp).unwrap(),
            (tmp.join("a (3).txt"), true)
        );

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let bad = OsStr::from_bytes(b"bad\xff.e\xfe");
            assert!(!m.resolve_components(&[bad], tmp).unwrap().1);
            let (p2, r2) = m.resolve_components(&[bad], tmp).unwrap();
            assert!(r2);
            assert_eq!(p2, tmp.join(OsStr::from_bytes(b"bad\xff (2).e\xfe")));
        }
    }

    #[test]
    fn test_path_mapper_different_dirs_no_collision() {
        let tmp = Path::new("/tmp");
        let mut m = PathMapper::with_fs(CASE_SENSITIVE);
        let (p1, r1) = m.resolve_posix_path("dir1/foo.txt", tmp).unwrap();
        let (p2, r2) = m.resolve_posix_path("dir2/foo.txt", tmp).unwrap();
        assert!(!r1);
        assert!(!r2);
        assert_ne!(p1, p2);
    }

    #[test]
    fn test_path_mapper_triple_collision() {
        let tmp = Path::new("/tmp");
        let mut m = PathMapper::with_fs(CASE_SENSITIVE);
        let (_, r1) = m.resolve_posix_path("foo.txt", tmp).unwrap();
        let (_, r2) = m.resolve_posix_path("foo.txt", tmp).unwrap();
        let (p3, r3) = m.resolve_posix_path("foo.txt", tmp).unwrap();
        assert!(!r1);
        assert!(r2);
        assert!(r3);
        assert!(p3.to_string_lossy().contains("(3)"));
    }

    #[test]
    fn test_path_mapper_case_sensitivity_modes() {
        let tmp = Path::new("/tmp");

        let mut cs = PathMapper::with_fs(CASE_SENSITIVE);
        assert!(!cs.resolve_posix_path("Foo.txt", tmp).unwrap().1);
        assert!(!cs.resolve_posix_path("foo.txt", tmp).unwrap().1);

        let mut ci = PathMapper::with_fs(CASE_INSENSITIVE);
        assert!(!ci.resolve_posix_path("Foo.txt", tmp).unwrap().1);
        let (p2, r2) = ci.resolve_posix_path("foo.txt", tmp).unwrap();
        assert!(r2);
        assert_eq!(p2, tmp.join("foo (2).txt"));

        // Case-equivalent parent directories reuse the canonical directory name.
        assert!(!ci.resolve_posix_path("Dir/a.txt", tmp).unwrap().1);
        let (p3, r3) = ci.resolve_posix_path("dir/a.txt", tmp).unwrap();
        assert!(r3);
        assert_eq!(p3, tmp.join("Dir").join("a (2).txt"));
        let (p4, r4) = ci.resolve_posix_path("dir/b.txt", tmp).unwrap();
        assert!(!r4);
        assert_eq!(p4, tmp.join("Dir").join("b.txt"));
    }

    #[test]
    fn test_path_mapper_dir_and_leaf_collisions() {
        let tmp = Path::new("/tmp");

        // Duplicate and case-clashing directory entries do not create "(2)" dirs.
        let mut ci = PathMapper::with_fs(CASE_INSENSITIVE);
        assert_eq!(
            ci.resolve_dir_components(&["Dir"], tmp).unwrap(),
            (tmp.join("Dir"), false)
        );
        assert_eq!(
            ci.resolve_dir_components(&["dir"], tmp).unwrap(),
            (tmp.join("Dir"), false)
        );

        // Leaf after dir is renamed.
        assert_eq!(
            ci.resolve_posix_path("dir", tmp).unwrap(),
            (tmp.join("dir (2)"), true)
        );

        // Dir and descendants after leaf share a renamed parent directory.
        let mut m = PathMapper::with_fs(CASE_SENSITIVE);
        assert_eq!(
            m.resolve_posix_path("foo", tmp).unwrap(),
            (tmp.join("foo"), false)
        );
        assert_eq!(
            m.resolve_dir_components(&["foo"], tmp).unwrap(),
            (tmp.join("foo (2)"), true)
        );
        assert_eq!(
            m.resolve_posix_path("foo/bar.txt", tmp).unwrap(),
            (tmp.join("foo (2)").join("bar.txt"), true)
        );

        // Pre-reserving parent dirs renames the leaf instead of the directory.
        let mut pre = PathMapper::with_fs(CASE_SENSITIVE);
        pre.reserve_parent_dirs(&["1a2b-3c4d", "DCIM", "IMG.jpg"]);
        assert_eq!(
            pre.resolve_posix_path("1a2b-3c4d", tmp).unwrap(),
            (tmp.join("1a2b-3c4d (2)"), true)
        );
        assert_eq!(
            pre.resolve_posix_path("1a2b-3c4d/DCIM/IMG.jpg", tmp)
                .unwrap(),
            (tmp.join("1a2b-3c4d").join("DCIM").join("IMG.jpg"), false)
        );
    }

    #[test]
    fn test_path_mapper_unicode_normalization_modes() {
        let tmp = Path::new("/tmp");
        let nfc = "caf\u{00E9}.txt";
        let nfd = "cafe\u{0301}.txt";
        let upper_nfd = "CAFE\u{0301}.txt";

        let mut cs = PathMapper::with_fs(CASE_SENSITIVE);
        assert!(!cs.resolve_posix_path(nfc, tmp).unwrap().1);
        assert!(!cs.resolve_posix_path(nfd, tmp).unwrap().1);

        let mut ci = PathMapper::with_fs(CASE_INSENSITIVE);
        assert!(!ci.resolve_posix_path(nfc, tmp).unwrap().1);
        assert!(!ci.resolve_posix_path(nfd, tmp).unwrap().1);

        let mut uni = PathMapper::with_fs(UNICODE_NORMALIZING);
        assert!(!uni.resolve_posix_path(nfc, tmp).unwrap().1);
        assert!(uni.resolve_posix_path(nfd, tmp).unwrap().1);
        assert!(!uni.resolve_posix_path(upper_nfd, tmp).unwrap().1);

        let mut both = PathMapper::with_fs(CASE_AND_UNICODE);
        assert!(!both.resolve_posix_path(nfc, tmp).unwrap().1);
        assert!(both.resolve_posix_path(nfd, tmp).unwrap().1);
        assert!(both.resolve_posix_path(upper_nfd, tmp).unwrap().1);
    }

    #[test]
    fn test_fs_properties_probe_cleans_up_and_falls_back() {
        let tmp = tempfile::tempdir().unwrap();
        let _props = FsProperties::probe(tmp.path());
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);

        let missing = tmp.path().join("does-not-exist");
        assert_eq!(
            FsProperties::probe(&missing),
            FsProperties::platform_default()
        );
    }
}
