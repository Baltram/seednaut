use clap::{ArgAction, Args, Parser, Subcommand};
use std::path::PathBuf;

/// A tool to inspect, verify and extract Seedvault backups.
///
/// The 12-word mnemonic phrase is required to decrypt the backup. It can be
/// provided through an interactive prompt or piped via stdin.
///
/// Supports version 2 app backups and version 0 file backups.
///
/// Interactive mode:
///   Run without arguments or with a single path argument to enter interactive mode.
#[derive(Parser, Debug)]
#[command(author, version, about)]
#[command(disable_help_flag = true)]
#[command(after_help = EXAMPLES)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// Print help
    #[arg(long, short, action = ArgAction::HelpLong)]
    pub help: Option<bool>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Command {
    /// List available snapshots
    ///
    /// With --referenced, prints every repository file referenced by the selected
    /// snapshots (snapshot, blob, and chunk files), sorted and deduplicated.
    /// Snapshots that could not be loaded are not included, so files only they
    /// reference are not listed.
    #[command(arg_required_else_help = true)]
    List(ListArgs),
    /// Inspect the contents of snapshots (packages, files)
    #[command(arg_required_else_help = true)]
    Inspect(InspectArgs),
    /// Verify the integrity of all chunks in snapshots
    ///
    /// Exits with a non-zero status if any chunk is missing or corrupted. When
    /// no snapshot indices are given, corrupted or unreadable snapshots and file
    /// snapshots that cannot be decrypted with the given mnemonic also count as
    /// errors.
    /// App snapshots made with a different mnemonic (e.g. by another device)
    /// are skipped.
    #[command(arg_required_else_help = true)]
    Verify(SnapshotSelector),
    /// Extract files and data from snapshots
    #[command(arg_required_else_help = true)]
    Extract(ExtractArgs),
}

/// Arguments for selecting one or more snapshots.
#[derive(Args, Debug, Clone)]
pub struct SnapshotSelector {
    /// The input path (snapshot file or directory)
    pub path: PathBuf,

    /// Indices of snapshots to target. If omitted, all snapshots are targeted.
    #[arg(required = false)]
    pub snapshots: Vec<u32>,
}

/// Arguments for the 'list' command.
#[derive(Args, Debug, Clone)]
pub struct ListArgs {
    #[command(flatten)]
    pub selector: SnapshotSelector,

    /// Print referenced repository files instead of snapshots, one per line
    #[arg(long)]
    pub referenced: bool,
}

/// Arguments for the 'inspect' command.
#[derive(Args, Debug, Clone)]
pub struct InspectArgs {
    #[command(flatten)]
    pub selector: SnapshotSelector,

    /// Print the complete snapshot metadata as JSON.
    #[arg(long, verbatim_doc_comment)]
    pub raw_json: bool,
}

/// Arguments for the 'extract' command.
#[derive(Args, Debug, Clone)]
pub struct ExtractArgs {
    #[command(flatten)]
    pub selector: SnapshotSelector,

    /// Output directory for extracted files
    #[arg(short, long = "out")]
    pub out_dir: PathBuf,

    /// Regex to filter packages or file paths for extraction
    #[arg(short = 'm', long = "match", value_name = "REGEX")]
    pub pattern_str: Option<String>,

    /// Unpack archives (.tar) and convert databases (.db) to a readable format
    #[arg(short, long)]
    pub export: bool,
}
