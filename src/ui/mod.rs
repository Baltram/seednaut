pub mod mnemonic;
pub mod path;
pub mod style;

use console::Term;
use indicatif::MultiProgress;
use std::io::{IsTerminal, Write, stderr};
use std::time::Duration;

/// Prints a line to stdout above the progress bars. Unlike
/// `ProgressBar::println`, this also prints when the bars are hidden
/// because the output is not a terminal.
pub fn println_above(mp: &MultiProgress, line: &str) {
    mp.suspend(|| println!("{line}"));
}

/// Like [`println_above`], but prints to stderr.
pub fn eprintln_above(mp: &MultiProgress, line: &str) {
    mp.suspend(|| eprintln!("{line}"));
}

/// Formats a duration as `HH:MM:SS`, like indicatif's `elapsed_precise`.
pub fn format_elapsed(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

/// Clears terminal content from the cursor position down and prints a newline.
///
/// This prevents inquire prompt artifacts (autocomplete suggestions, help text)
/// from leaking into the next shell prompt after Ctrl+C interrupts a prompt.
pub fn cleanup_terminal() {
    if stderr().is_terminal() {
        // \x1b[0J clears from cursor to end of screen (same as crossterm's Clear(ClearType::FromCursorDown))
        let mut err = stderr();
        let _ = writeln!(err, "\x1b[0J");
        let _ = err.flush();
    }
}

fn wait_for_key_press_with_message(message: &str) {
    let term = Term::stdout();

    if term.write_line(message).is_err() {
        return;
    }

    let _ = term.read_key();
    let lines = message.matches('\n').count() + 1;
    let _ = term.clear_last_lines(lines);
}

/// Waits for the user to press any key before continuing.
///
/// This is best-effort UI behavior; terminal errors are ignored so the program
/// does not panic after an otherwise successful operation.
pub fn wait_for_key_press() {
    wait_for_key_press_with_message("\n--- Operation complete. Press any key to continue ---");
}

/// Waits for the user to press any key before exiting after an interactive error.
pub fn wait_for_exit_key() {
    wait_for_key_press_with_message("\nPress any key to exit...");
}
