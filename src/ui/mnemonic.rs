use anyhow::{Context, Result, anyhow, bail};
use bip39::{Language, Mnemonic};
use inquire::{InquireError, Password, PasswordDisplayMode, validator::Validation};
use std::io::{IsTerminal, Read, Write, stderr, stdin};
use thiserror::Error;

/// Returned when the user cancels or interrupts an interactive prompt.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptAbort {
    #[error("Aborted.")]
    Canceled,
    #[error("Interrupted.")]
    Interrupted,
}

/// Custom error for more user-friendly mnemonic validation messages.
#[derive(Error, Debug)]
enum MnemonicError {
    #[error("Mnemonic must have 12 words, but it has {0}.")]
    BadWordCount(usize),
    #[error("Mnemonic contains an unknown word (word #{0}).")]
    UnknownWord(usize),
    #[error("{0}")]
    Other(String),
}

impl From<bip39::Error> for MnemonicError {
    fn from(error: bip39::Error) -> Self {
        match error {
            bip39::Error::BadWordCount(count) => MnemonicError::BadWordCount(count),
            bip39::Error::UnknownWord(index) => MnemonicError::UnknownWord(index + 1), // Use 1-based index
            _ => MnemonicError::Other(error.to_string()),
        }
    }
}

/// Parses a case-insensitive user-provided string into a BIP39 Mnemonic.
fn parse_mnemonic(input: &str) -> Result<Mnemonic, MnemonicError> {
    let normalized = input.trim().to_lowercase();
    Mnemonic::parse_in(Language::English, normalized).map_err(Into::into)
}

/// A validator for `inquire` to check if the input is a valid mnemonic phrase.
fn mnemonic_validator(input: &str) -> Result<Validation, Box<dyn std::error::Error + Send + Sync>> {
    match parse_mnemonic(input) {
        Ok(_) => Ok(Validation::Valid),
        Err(e) => Ok(Validation::Invalid(e.to_string().into())),
    }
}

/// Obtains the mnemonic, either from stdin (if not a TTY) or an interactive prompt.
pub fn get_mnemonic() -> Result<Mnemonic> {
    let mnemonic_str = if !stdin().is_terminal() {
        if stderr().is_terminal() {
            eprintln!("Reading mnemonic from stdin...");
        }
        let mut buffer = String::new();
        stdin()
            .read_to_string(&mut buffer)
            .context("Failed to read mnemonic from stdin")?;
        if buffer.trim().is_empty() {
            bail!("No mnemonic found on stdin");
        }
        buffer
    } else {
        if !stderr().is_terminal() {
            bail!(
                "Cannot prompt for mnemonic because stderr is not a terminal; \
                 pipe the mnemonic via stdin instead."
            );
        }

        const HELP: &str =
            "Paste or type the phrase, separated by spaces. Ctrl+R to show/hide words.";
        // Reserve enough rows so line wrapping or a validation error will not
        // scroll the screen while typing, then save the cursor position. On
        // Ctrl+C or an unexpected prompt error we restore and clear from there
        // so plaintext mnemonic words never remain on screen.
        let term = console::Term::stderr();
        #[cfg(unix)]
        let ansi_supported =
            std::env::var_os("TERM").as_deref() != Some(std::ffi::OsStr::new("dumb"));
        #[cfg(not(unix))]
        let ansi_supported = term.features().colors_supported();
        if ansi_supported {
            let (raw_rows, raw_cols) = term.size();
            let rows = if raw_rows == 0 {
                24
            } else {
                usize::from(raw_rows)
            };
            let cols = if raw_cols == 0 {
                80
            } else {
                usize::from(raw_cols)
            };
            let reserve = (52_usize.div_ceil(cols)
                + 220_usize.div_ceil(cols)
                + (HELP.len() + 5).div_ceil(cols)
                + 1)
            .min(rows.saturating_sub(1));
            let mut err = stderr();
            if reserve > 0 {
                let _ = write!(err, "{}\x1b[{reserve}A", "\n".repeat(reserve));
            }
            let _ = write!(err, "\r\x1b7");
            let _ = err.flush();
        }
        let clear_prompt = || {
            if ansi_supported {
                let mut err = stderr();
                let _ = write!(err, "\x1b8\x1b[0J");
                let _ = err.flush();
            }
        };
        match Password::new("Enter your 12-word Seedvault mnemonic phrase:")
            .with_display_mode(PasswordDisplayMode::Masked)
            .with_display_toggle_enabled()
            .without_confirmation()
            .with_validator(mnemonic_validator)
            .with_help_message(HELP)
            .prompt()
        {
            Ok(s) => s,
            Err(InquireError::OperationInterrupted) => {
                clear_prompt();
                return Err(PromptAbort::Interrupted.into());
            }
            Err(InquireError::OperationCanceled) => {
                return Err(PromptAbort::Canceled.into());
            }
            Err(e) => {
                clear_prompt();
                return Err(anyhow::anyhow!(
                    "Failed to read mnemonic from interactive prompt: {}",
                    e
                ));
            }
        }
    };

    parse_mnemonic(&mnemonic_str).map_err(|e| anyhow!("Invalid mnemonic phrase: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_mnemonic_valid() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let res = parse_mnemonic(phrase);
        assert!(res.is_ok());
    }

    #[test]
    fn test_parse_mnemonic_invalid_word_count() {
        let phrase = "abandon abandon";
        let res = parse_mnemonic(phrase);
        assert!(matches!(res, Err(MnemonicError::BadWordCount(2))));
    }

    #[test]
    fn test_parse_mnemonic_unknown_word() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon foo";
        let res = parse_mnemonic(phrase);
        assert!(matches!(res, Err(MnemonicError::UnknownWord(12))));
    }
}
