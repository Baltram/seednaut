use directories::UserDirs;
use inquire::{
    CustomUserError, Text,
    autocompletion::{Autocomplete, Replacement},
    ui::{Color, RenderConfig, StyleSheet},
    validator::Validation,
};
use std::fs;
use std::path::{self, PathBuf};

/// Number of items to show in the autocomplete dropdown
const AUTOCOMPLETE_PAGE_SIZE: usize = 7;

/// Ensures a path string ends with a path separator.
fn ensure_trailing_separator(mut s: String) -> String {
    if !s.chars().last().is_some_and(path::is_separator) {
        s.push(path::MAIN_SEPARATOR);
    }
    s
}

fn is_snapshot_file(name: &str) -> bool {
    name.ends_with(".snapshot") || name.ends_with(".SeedSnap")
}

/// Cleans user input to handle Drag & Drop behavior (stripping quotes)
/// and whitespace.
fn clean_path(input: &str) -> String {
    input
        .trim()
        .trim_matches(&['\'', '"'][..])
        .trim()
        .to_string()
}

/// Expands a leading `~` to the user's home directory.
/// If no `UserDirs` is provided, it attempts to create one.
/// Only expands exactly `~`, `~/...`, or `~\\...` (Windows).
/// Returns the expanded path or the original input unchanged.
fn expand_home(input: &str, user_dirs: Option<&UserDirs>) -> PathBuf {
    let home = user_dirs
        .map(|d| d.home_dir().to_path_buf())
        .or_else(|| UserDirs::new().map(|d| d.home_dir().to_path_buf()));

    let Some(home) = home else {
        return PathBuf::from(input);
    };

    if input == "~" {
        return home;
    }
    if let Some(rest) = input.strip_prefix("~/") {
        return home.join(rest);
    }
    #[cfg(windows)]
    if let Some(rest) = input.strip_prefix("~\\") {
        return home.join(rest);
    }

    PathBuf::from(input)
}

/// A robust autocompleter for file system paths.
/// Suggests common user directories when input is empty, and
/// scans the filesystem for partial matches.
#[derive(Clone)]
struct FileSystemCompleter {
    user_dirs: Option<UserDirs>,
    include_snapshot_files: bool,
}

impl FileSystemCompleter {
    fn new(include_snapshot_files: bool) -> Self {
        Self {
            user_dirs: UserDirs::new(),
            include_snapshot_files,
        }
    }

    /// Determines the search directory and filename prefix based on user input.
    /// Returns (base_directory, filename_prefix) for filtering suggestions.
    fn get_search_context(&self, clean_input: &str) -> (PathBuf, String) {
        if clean_input.is_empty() {
            return (PathBuf::from("."), String::new());
        }
        if clean_input.chars().last().is_some_and(path::is_separator) {
            return (
                expand_home(clean_input, self.user_dirs.as_ref()),
                String::new(),
            );
        }
        if let Some(idx) = clean_input.rfind(path::is_separator) {
            let dir_part = &clean_input[..=idx];
            let prefix = &clean_input[idx + 1..];
            (
                expand_home(dir_part, self.user_dirs.as_ref()),
                prefix.to_string(),
            )
        } else {
            (PathBuf::from("."), clean_input.to_string())
        }
    }
}

impl Autocomplete for FileSystemCompleter {
    fn get_suggestions(&mut self, input: &str) -> Result<Vec<String>, CustomUserError> {
        let clean = clean_path(input);

        if clean.is_empty() {
            let mut suggestions = Vec::new();

            if let Some(dirs) = &self.user_dirs {
                // Prefer common drop locations for non-technical users.
                if let Some(p) = dirs.desktop_dir() {
                    suggestions.push(ensure_trailing_separator(p.display().to_string()));
                }
                if let Some(p) = dirs.document_dir() {
                    suggestions.push(ensure_trailing_separator(p.display().to_string()));
                }
                if let Some(p) = dirs.download_dir() {
                    suggestions.push(ensure_trailing_separator(p.display().to_string()));
                }
                suggestions.push(ensure_trailing_separator(
                    dirs.home_dir().display().to_string(),
                ));
            }
            suggestions.push(String::from("."));
            return Ok(suggestions);
        }

        if clean == "~" {
            if let Some(dirs) = &self.user_dirs {
                return Ok(vec![ensure_trailing_separator(
                    dirs.home_dir().display().to_string(),
                )]);
            }
            return Ok(Vec::new());
        }

        let (base_dir, prefix) = self.get_search_context(&clean);
        let mut suggestions = Vec::new();

        if prefix == ".." && expand_home(&clean, self.user_dirs.as_ref()).is_dir() {
            suggestions.push(ensure_trailing_separator(clean.clone()));
        }

        if let Ok(entries) = fs::read_dir(base_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_dir = path.is_dir();
                let name = entry.file_name().to_string_lossy().to_string();

                let is_candidate = is_dir
                    || (self.include_snapshot_files && is_snapshot_file(&name) && path.is_file());
                if !is_candidate {
                    continue;
                }

                if name.to_lowercase().starts_with(&prefix.to_lowercase()) {
                    let suggestion =
                        if clean.chars().any(path::is_separator) || clean.starts_with('~') {
                            path.to_string_lossy().to_string()
                        } else {
                            name
                        };

                    suggestions.push(if is_dir {
                        ensure_trailing_separator(suggestion)
                    } else {
                        suggestion
                    });
                }
            }
        }

        suggestions.sort();
        Ok(suggestions)
    }

    fn get_completion(
        &mut self,
        input: &str,
        highlighted_suggestion: Option<String>,
    ) -> Result<Replacement, CustomUserError> {
        if let Some(s) = highlighted_suggestion {
            return Ok(Replacement::Some(s));
        }

        // Auto-complete if there is exactly one match.
        let suggestions = self.get_suggestions(input)?;
        if suggestions.len() == 1 {
            return Ok(Replacement::Some(suggestions[0].clone()));
        }

        Ok(Replacement::None)
    }
}

/// A Generic helper to prompt for a path with standardized styling and behavior
fn prompt_path(
    message: &str,
    help_msg: &str,
    must_exist: bool,
    must_be_dir_if_exists: bool,
    include_snapshot_files: bool,
) -> Result<PathBuf, inquire::InquireError> {
    let user_dirs = UserDirs::new();

    let validator = |input: &str| {
        let cleaned = clean_path(input);
        if cleaned.is_empty() {
            return Ok(Validation::Invalid("Please enter a path.".into()));
        }

        let path = expand_home(&cleaned, user_dirs.as_ref());

        if must_exist && !path.exists() {
            return Ok(Validation::Invalid("This path does not exist.".into()));
        }

        if must_be_dir_if_exists
            && let Err(e) = crate::commands::extract::validate_output_dir(&path)
        {
            return Ok(Validation::Invalid(e.to_string().into()));
        }

        if !must_exist
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            return Ok(Validation::Invalid(
                "The parent folder for this path doesn't exist.".into(),
            ));
        }

        Ok(Validation::Valid)
    };

    let completer = FileSystemCompleter::new(include_snapshot_files);

    let option_style = StyleSheet::new().with_fg(Color::DarkCyan);
    let selected_option_style = StyleSheet::new().with_fg(Color::LightCyan);
    let render_config = RenderConfig::default()
        .with_option(option_style)
        .with_selected_option(Some(selected_option_style));

    let input = Text::new(message)
        .with_placeholder("Type, paste, or drag & drop a path")
        .with_help_message(help_msg)
        .with_autocomplete(completer)
        .with_validator(validator)
        .with_page_size(AUTOCOMPLETE_PAGE_SIZE)
        .with_render_config(render_config)
        .prompt()?;

    Ok(expand_home(&clean_path(&input), user_dirs.as_ref()))
}

/// Helper for getting backup source
/// Ensures the path exists (can be a file or directory).
pub fn get_backup_input_path() -> Result<PathBuf, inquire::InquireError> {
    prompt_path(
        "Enter input path\n>",
        "↑↓ and <tab> to select suggestion",
        true,
        false,
        true,
    )
}

/// Helper for getting extraction target
/// Allows non-existent directories (as long as parent exists) so we can create them.
pub fn get_target_output_path() -> Result<PathBuf, inquire::InquireError> {
    prompt_path(
        "Enter output path\n>",
        "↑↓ and <tab> to select suggestion",
        false,
        true,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ensure_trailing_separator() {
        assert_eq!(
            ensure_trailing_separator("foo".to_string()),
            format!("foo{}", path::MAIN_SEPARATOR)
        );
        assert_eq!(
            ensure_trailing_separator(format!("foo{}", path::MAIN_SEPARATOR)),
            format!("foo{}", path::MAIN_SEPARATOR)
        );
        assert_eq!(ensure_trailing_separator("foo/".to_string()), "foo/");
    }

    #[test]
    fn test_clean_path() {
        assert_eq!(clean_path("  /tmp/foo  "), "/tmp/foo");
        assert_eq!(clean_path("' /tmp/foo '"), "/tmp/foo");
        assert_eq!(clean_path("\"/tmp/foo\""), "/tmp/foo");
    }

    #[test]
    fn test_expand_home_bare_tilde() {
        let home = UserDirs::new().unwrap().home_dir().to_path_buf();
        let result = expand_home("~", None);
        assert_eq!(result, home);
    }

    #[test]
    fn test_expand_home_tilde_slash() {
        let home = UserDirs::new().unwrap().home_dir().to_path_buf();
        let result = expand_home("~/foo", None);
        assert_eq!(result, home.join("foo"));
    }

    #[test]
    fn test_expand_home_does_not_expand_tilde_username() {
        let result = expand_home("~otheruser", None);
        assert!(result.as_path() == std::path::Path::new("~otheruser"));
    }

    #[test]
    fn test_completer_snapshot_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("subdir")).unwrap();
        fs::write(dir.path().join("abc.snapshot"), b"").unwrap();
        fs::write(dir.path().join("123.SeedSnap"), b"").unwrap();
        fs::write(dir.path().join("other.txt"), b"").unwrap();

        let input = ensure_trailing_separator(dir.path().to_string_lossy().into_owned());
        let with_snaps = FileSystemCompleter::new(true)
            .get_suggestions(&input)
            .unwrap();
        assert_eq!(
            with_snaps,
            vec![
                dir.path()
                    .join("123.SeedSnap")
                    .to_string_lossy()
                    .to_string(),
                dir.path()
                    .join("abc.snapshot")
                    .to_string_lossy()
                    .to_string(),
                ensure_trailing_separator(dir.path().join("subdir").to_string_lossy().into_owned()),
            ]
        );

        let dirs_only = FileSystemCompleter::new(false)
            .get_suggestions(&input)
            .unwrap();
        assert_eq!(
            dirs_only,
            vec![ensure_trailing_separator(
                dir.path().join("subdir").to_string_lossy().into_owned()
            )]
        );
    }

    #[test]
    fn test_completer_dot_and_dotdot() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("child")).unwrap();
        fs::create_dir(dir.path().join(".SeedVaultAndroidBackup")).unwrap();

        let mut completer = FileSystemCompleter::new(true);
        let dot_input = format!(
            "{}.",
            ensure_trailing_separator(dir.path().to_string_lossy().into_owned())
        );
        assert_eq!(
            completer.get_suggestions(&dot_input).unwrap(),
            vec![ensure_trailing_separator(
                dir.path()
                    .join(".SeedVaultAndroidBackup")
                    .to_string_lossy()
                    .into_owned()
            )]
        );

        let dotdot_input = format!(
            "{}..",
            ensure_trailing_separator(dir.path().to_string_lossy().into_owned())
        );
        assert_eq!(
            completer.get_suggestions(&dotdot_input).unwrap(),
            vec![ensure_trailing_separator(dotdot_input)]
        );
    }
}
