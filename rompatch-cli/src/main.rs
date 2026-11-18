//! rompatch command-line interface.
//!
//! NOTE on help text: this crate builds clap with `default-features = false`
//! (keeps the dependency tree tiny — see DESIGN.md §4), which means clap's
//! built-in `--help` generation is NOT compiled in. Help is printed by hand
//! below, and intercepted before clap sees the flag.

use clap::{Arg, ArgAction, Command};
use std::path::{Path, PathBuf};
use yansi::Paint;

use rompatch::{ApplyOptions, BatchJob, BatchOptions, BatchReport, JobStatus};

const MAIN_HELP: &str = "Usage: rompatch <COMMAND> [OPTIONS]

Commands:
  apply       Apply a patch to a single source ROM (BPS, IPS, xdelta3)
  batch       Apply many <SOURCE> <PATCH> pairs in parallel
  recover     Replay an in-place journal left by an interrupted --in-place run
  create-bps  Create a BPS patch from a source and target ROM (hidden)
  create-ips  Create an IPS patch from a source and target ROM (hidden)
  create-xd3  Create an xdelta3 patch from a source and target ROM (hidden)

Run 'rompatch <COMMAND> --help' for more information.";

const APPLY_HELP: &str = "Usage: rompatch apply <SOURCE> <PATCH> [-o OUTPUT] [OPTIONS]

Apply a BPS, IPS, or xdelta3 patch to a source ROM.

Arguments:
  <SOURCE>    Path to the source ROM
  <PATCH>     Path to the patch file (.bps, .ips, .xd3)

Options:
  -o, --output <PATH>       Output file path (default: <source>.patched.<ext>)
  --in-place                Patch the source file itself (no separate output).
                            Cannot be combined with -o pointing at another file.
  --no-verify               Skip hash verification (faster)
  --expect-before <HASH>    Expected source hash (SHA-256 hex)
  --expect-after <HASH>     Expected output hash (SHA-256 hex)
  --format <FMT>            Force the patch format, skip detection. FMT:
                            bps, ips, xdelta3 (alias: xd3). Also accepted and
                            then refused as unsupported: pps, ups.
                            The magic bytes are ALWAYS read: if they disagree
                            with --format, the job is refused (exit 2).
  -v, --verbose             Step-by-step log on stdout. -vv adds per-file
                            detail (magic hex, SHA-256s, VCDIFF windows).
  -h, --help                Print help

Verification notes:
  - BPS: Always verified via CRC32 (built into the format)
  - IPS: No built-in verification
  - xdelta3: Uses SHA-256. If no hash is provided, verification is skipped.
    Use --expect-before to verify the source ROM before applying.
    Use --expect-after to verify the output ROM after applying.
    Idempotent skip is enabled by default: if the source already matches the
    target, the patch is skipped and NO output file is written (the source is
    already the patched ROM).

Output safety:
  - Output is staged in <output>.part and renamed into place only on success.
  - A failed or skipped apply leaves no partial or empty file behind.
  - Patching a file onto itself is refused unless you pass --in-place.

In-place mode (--in-place):
  xdelta3 uses a two-phase write-back: every window is decoded while the source
  is still untouched, the original bytes of the ranges about to be overwritten
  are saved in <source>.xdelta-journal.tmp and fsync'd, and only then are those
  ranges rewritten. A write failure replays the journal, so the file is either
  the old ROM or the new one, never a torn mix. The inode survives, so hard
  links see the patched bytes. (Over 1 GiB of changed bytes it falls back to a
  temp file + rename, which does replace the inode.)

  BPS and IPS build the whole output in RAM, so their --in-place is the staged
  write renamed over the source. That is crash-safe and keeps the source's
  permission bits, but it replaces the inode: other hard links (and reflink or
  dedup copies) keep pointing at the UNPATCHED content.

  --expect-before is the only check that can stop a wrong patch BEFORE it
  touches your only copy. --expect-after is verified after the write-back, so it
  can report a bad result but cannot undo it. If a run dies mid-write, heal the
  file with: rompatch recover <SOURCE>";

const BATCH_HELP: &str = "Usage: rompatch batch <SOURCE> <PATCH> [<SOURCE> <PATCH> ...] [OPTIONS]

Apply several patches in parallel, one worker thread per pair.

Arguments:
  <SOURCE> <PATCH>   One or more pairs, given as positional arguments in order.
                     The count must be even.

Options:
  --output-dir <DIR>      Write every output into DIR (created if missing).
                          Default: each output sits next to its own source.
  --in-place              Each job rewrites its own source. Cannot be combined
                          with --output-dir. Guard it with a BEFORE hash per line.
  --jobs <N>              Worker threads (default: number of CPU cores).
  --no-verify             Skip hash verification for all jobs.
  --manifest <FILE>       Read the jobs from a manifest file instead of pairs.
                          Mutually exclusive with positional pairs.
  --no-progress           Do not draw per-file progress bars.
  --format <FMT>          Force the format for EVERY job in the run (global).
                          Same rules as 'apply --format'. A job whose magic
                          disagrees is a failed job (exit 1), not a usage error.
  -v, --verbose           Per-job step blocks printed after the run, in input
                          order. Needs --no-progress: step lines and live bars
                          cannot share a terminal (refused with exit 2).
  -h, --help              Print help

Notes:
  - Each output defaults to <source>.patched.<ext> next to that source.
  - Every pair is independent: one bad patch is reported as a failed job and
    does not stop the others. Nothing is left behind for a failed job.
  - With --in-place the results table shows 'in place' instead of 'applied':
    the source file is the output. A row annotated with 'recovered' means that
    source had a journal from a crashed run and was repaired before patching.
  - --manifest FILE is one job per line:
      SOURCE  PATCH  [AFTER_SHA256]  [BEFORE_SHA256]
    AFTER is the expected OUTPUT hash, BEFORE the expected SOURCE hash. '-' in a
    hash column means 'no hash here'. '#' starts a comment at a token start; blank
    lines are ignored; quote a path to keep spaces ('Final Fantasy VI (USA).sfc'
    works). Relative paths resolve against the manifest's own directory, so a list
    can live in a lists/ folder and name ../roms/...
  - AFTER enables idempotent skip (the source already IS the patched ROM, so nothing
    is written) and output verification for EVERY format, not just xdelta3. BEFORE is
    the check that stops a wrong patch before a file is touched - the only one that
    protects an --in-place job. A hash of the wrong length is rejected with its line
    number, so a pasted-and-truncated hash cannot slip through.
  - With --in-place and no manifest hashes, a wrong patch rewrites sources that cannot
    be rolled back; the run says so, and counts exactly the unguarded jobs.

See 'rompatch apply --help' for how in-place rewriting works per format.";

const RECOVER_HELP: &str = "Usage: rompatch recover <SOURCE> [<SOURCE> ...]

Replay an in-place rollback journal without applying anything.

An --in-place xdelta3 apply saves the bytes it is about to overwrite in
<source>.xdelta-journal.tmp before touching the file, and deletes the journal
when the rewrite completes. If the run is killed mid-write, the source is left
half-patched and the journal is the only copy of the bytes that were lost.

  rompatch recover game.rom        restore game.rom from its journal
  rompatch recover *.rom           same, for a whole folder

Arguments:
  <SOURCE>   One or more source ROMs to check and, if needed, restore.

Options:
  -v, --verbose  Show which journal path was checked for each file.
  -h, --help     Print help

Notes:
  - A journal is replayed automatically before any apply, so manual recovery is
    only needed when you want to restore a file WITHOUT patching it again.
  - A journal is versioned and magic-checked; a corrupt one is reported and kept
    on disk rather than half-applied.
  - If the journal exists but its source file is gone, the original content is
    unrecoverable and rompatch says so.";

const CREATE_BPS_HELP: &str = "Usage: rompatch create-bps <SOURCE> <TARGET> [-o OUTPUT]

Create a BPS patch that transforms SOURCE into TARGET.

Arguments:
  <SOURCE>    Path to the source ROM
  <TARGET>    Path to the target ROM

Options:
  -o, --output <PATH>   Output patch file path (default: <source>.bps)
  -v, --verbose         Step-by-step log on stdout. -vv adds SHA-256 of source,
                        target and the created patch.
  -h, --help            Print help";

const CREATE_IPS_HELP: &str = "Usage: rompatch create-ips <SOURCE> <TARGET> [-o OUTPUT]

Create an IPS patch that transforms SOURCE into TARGET.

Arguments:
  <SOURCE>    Path to the source ROM
  <TARGET>    Path to the target ROM

Options:
  -o, --output <PATH>   Output patch file path (default: <source>.ips)
  -v, --verbose         Step-by-step log on stdout. -vv adds SHA-256 of source,
                        target and the created patch.
  -h, --help            Print help";

const CREATE_XD3_HELP: &str = "Usage: rompatch create-xd3 <SOURCE> <TARGET> [-o OUTPUT] [-1 .. -9]

Create an xdelta3 (VCDIFF) patch that transforms SOURCE into TARGET.

The patch is written with xdelta3's LZMA secondary compression, which is what the
scene's .xd3 files use and the only secondary compression rompatch can decode.
The patch is verified by default: rompatch decodes it back with its own decoder and
compares the result with TARGET before publishing, so a patch that would not apply
is never written to disk.

Arguments:
  <SOURCE>    Path to the source ROM
  <TARGET>    Path to the target ROM

Options:
  -o, --output <PATH>   Output patch file path (default: <source>.xd3)
  -0 .. -9              Compression level (xdelta3's own scale, default -6)
                        -0 disables string matching (the LZMA sections stay compressed)
  --no-verify           Skip the decode-back check (faster; publishes an unverified patch)
  -v, --verbose         Step-by-step log on stdout. -vv adds SHA-256 of source,
                        target and the created patch, plus the VCDIFF window count.
  -h, --help            Print help

Notes:
  - Source and target are read fully into memory, like create-bps and create-ips.
  - An empty SOURCE produces a compression-only patch (xdelta3's no -s mode).
  - xdelta3's own command-line tool also writes an application header naming its
    target file; patches from rompatch do not carry one. Both forms decode the same.
  - SOURCE is used read-only; nothing is written next to TARGET.";

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Hand-rolled help (clap's help feature is disabled in this build).
    if wants_help(&args) {
        print_help(&args);
        return;
    }

    let cli = Command::new("rompatch")
        .version("0.1.0")
        .about("Delta-patching utility for retro ROMs")
        .subcommand(
            Command::new("apply")
                .about("Apply a patch to a source ROM (BPS, IPS, xdelta3)")
                .arg(Arg::new("source").required(true).help("Path to the source ROM"))
                .arg(
                    Arg::new("patch")
                        .required(true)
                        .help("Path to the patch file (.bps, .ips, .xd3)"),
                )
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .value_name("PATH")
                        .help("Output file path (default: <source>.patched.<ext>)"),
                )
                // `SetTrue` is required: without it clap 4 defaults a bare flag
                // to `ArgAction::Set`, which demands a value and rejects
                // `--no-verify` outright (that was a live bug in 0.1.0).
                .arg(
                    Arg::new("no_verify")
                        .long("no-verify")
                        .action(ArgAction::SetTrue)
                        .help("Skip hash verification (faster)"),
                )
                .arg(
                    Arg::new("in_place")
                        .long("in-place")
                        .action(ArgAction::SetTrue)
                        .help("Patch the source file itself instead of writing a separate output"),
                )
                .arg(
                    Arg::new("expect_before")
                        .long("expect-before")
                        .value_name("HASH")
                        .help("Expected source hash (SHA-256 hex)"),
                )
                .arg(
                    Arg::new("expect_after")
                        .long("expect-after")
                        .value_name("HASH")
                        .help("Expected output hash (SHA-256 hex)"),
                )
                .arg(format_flag_arg())
                .arg(verbose_flag_arg()),
        )
        .subcommand(
            Command::new("batch")
                .about("Apply many <SOURCE> <PATCH> pairs in parallel")
                .arg(
                    Arg::new("pair")
                        .value_name("SOURCE PATCH")
                        // Paired up manually from this flat list. `num_args(2)`
                        // looks right but rejects valid batches in clap 4.6
                        // (WrongNumberOfValues), so a flat list + explicit
                        // validation is the reliable shape.
                        .num_args(1..)
                        .action(ArgAction::Append)
                        // Not `required`: `--manifest` is the other way to supply
                        // jobs. cmd_batch validates that exactly one is present.
                        .required(false)
                        .help("Pairs of <SOURCE> <PATCH>, in order"),
                )
                .arg(
                    Arg::new("manifest")
                        .long("manifest")
                        .value_name("FILE")
                        .help("Read jobs from a manifest: SOURCE PATCH [AFTER_SHA256] [BEFORE_SHA256]"),
                )
                .arg(
                    Arg::new("output_dir")
                        .long("output-dir")
                        .value_name("DIR")
                        .help("Write every output into DIR (created if missing)"),
                )
                .arg(
                    Arg::new("in_place")
                        .long("in-place")
                        .action(ArgAction::SetTrue)
                        .help("Each job rewrites its own source instead of writing an output"),
                )
                .arg(
                    Arg::new("jobs")
                        .long("jobs")
                        .value_name("N")
                        .help("Worker threads (default: CPU core count)"),
                )
                .arg(
                    Arg::new("no_verify")
                        .long("no-verify")
                        .action(ArgAction::SetTrue)
                        .help("Skip hash verification for all jobs"),
                )
                .arg(
                    Arg::new("no_progress")
                        .long("no-progress")
                        .action(ArgAction::SetTrue)
                        .help("Do not draw per-file progress bars"),
                )
                .arg(format_flag_arg())
                .arg(verbose_flag_arg()),
        )
        .subcommand(
            Command::new("recover")
                .about("Replay an in-place journal left by an interrupted --in-place run")
                .arg(
                    Arg::new("source")
                        .value_name("SOURCE")
                        .num_args(1..)
                        .required(true)
                        .help("Source ROM(s) to check and restore"),
                )
                .arg(verbose_flag_arg()),
        )
        .subcommand(
            Command::new("create-bps")
                .about("Create a BPS patch from a source and target ROM")
                .arg(Arg::new("source").required(true).help("Path to the source ROM"))
                .arg(Arg::new("target").required(true).help("Path to the target ROM"))
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .value_name("PATH")
                        .help("Output patch file path (default: <source>.bps)"),
                )
                .arg(verbose_flag_arg()),
        )
        .subcommand(
            Command::new("create-ips")
                .about("Create an IPS patch from a source and target ROM")
                .arg(Arg::new("source").required(true).help("Path to the source ROM"))
                .arg(Arg::new("target").required(true).help("Path to the target ROM"))
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .value_name("PATH")
                        .help("Output patch file path (default: <source>.ips)"),
                )
                .arg(verbose_flag_arg()),
        )
        .subcommand(
            Command::new("create-xd3")
                .about("Create an xdelta3 patch from a source and target ROM")
                .arg(Arg::new("source").required(true).help("Path to the source ROM"))
                .arg(Arg::new("target").required(true).help("Path to the target ROM"))
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .value_name("PATH")
                        .help("Output patch file path (default: <source>.xd3)"),
                )
                // NOTE: no clap `level` arg here on purpose. xdelta3 spells the level as
                // ten distinct flags (-0 .. -9), and clap 4 supports exactly ONE short per
                // Arg, so it cannot express that set without ten Args. The level is
                // therefore scanned out of argv (see `extract_level`) before clap parses
                // the rest. `-0`..`-9` do not collide with any other create-xd3 flag.
                .arg(
                    Arg::new("no_verify")
                        .long("no-verify")
                        .action(ArgAction::SetTrue)
                        .help("Skip the decode-back verification of the created patch"),
                )
                .arg(verbose_flag_arg()),
        );

    // xdelta3's compression level arrives as `-0`..`-9`, which clap cannot express as
    // one flag (see the comment on the create-xd3 subcommand). Pull it out of argv
    // first, then let clap parse everything else, so `-o`, `--no-verify` and the
    // positional pair keep clap's normal behaviour and exit-2 messages.
    let (argv, level) = extract_level(&args);
    let matches = match cli.try_get_matches_from(argv) {
        Ok(m) => m,
        Err(e) => e.exit(),
    };

    match matches.subcommand() {
        Some(("apply", m)) => cmd_apply(m),
        Some(("batch", m)) => cmd_batch(m),
        Some(("recover", m)) => cmd_recover(m),
        Some(("create-bps", m)) => cmd_create(m, "bps"),
        Some(("create-ips", m)) => cmd_create(m, "ips"),
        Some(("create-xd3", m)) => cmd_create_xd3(m, level),
        _ => {
            println!("{MAIN_HELP}");
            std::process::exit(1);
        }
    }
}

// ---------------------------------------------------------------------------
// Phase 4d flags: --format and -v/--verbose
// ---------------------------------------------------------------------------

/// `--format <fmt>`: force the patch format, skip detection.
///
/// Long-only by decision (no `-F`): every short in this CLI is a single-character
/// habit (`-o`, `-h`), and a format override is not a flag you type forty times a
/// day. Values are validated by `parse_format_flag` and not by clap's `value_parser`,
/// because the accepted set includes `pps`/`ups`, which are *recognised* formats we
/// deliberately cannot patch: a typed-out `--format ups` is a real question about a
/// real file, and the honest answer is "we read it, we cannot patch it" (exit 1),
/// not clap's usage error. A token outside the whole set is a typo, and that one is
/// exit 2 with the accepted list spelled out.
fn format_flag_arg() -> Arg {
    Arg::new("format")
        .long("format")
        .value_name("FMT")
        .help("Force the patch format and skip detection (bps, ips, xdelta3, xd3)")
}

/// `-v` / `-vv`: verbosity level.
///
/// `ArgAction::Count` is what makes `-vv` mean 2 without clap complaining about a
/// repeated short. Verified through probe4d.sh, not assumed: this crate builds clap
/// with `default-features = false`, so every feature we rely on has to be seen working.
fn verbose_flag_arg() -> Arg {
    Arg::new("verbose")
        .short('v')
        .long("verbose")
        .action(ArgAction::Count)
        .help("Step-by-step log on stdout; repeat for per-file detail (-vv)")
}

/// Read `--format`, exiting 2 when the value is not one of ours.
fn parse_format_flag(m: &clap::ArgMatches) -> Option<rompatch::PatchFormat> {
    let raw = m.get_one::<String>("format")?;
    match rompatch::PatchFormat::from_flag(raw) {
        Some(f) => Some(f),
        None => {
            println!(
                "{}",
                red(format!("✗ Error: --format {raw:?} is not a format rompatch knows."))
            );
            println!(
                "  Accepted: {}",
                rompatch::FORMAT_FLAG_VALUES.join(", ")
            );
            println!("  Patchable: bps, ips, xdelta3 (pps/ups are recognised, not supported).");
            std::process::exit(2);
        }
    }
}

/// Verbosity level from `-v` counting. 0 = off, 1 = `-v`, 2+ = `-vv`.
fn verbosity(m: &clap::ArgMatches) -> u8 {
    m.get_count("verbose").min(2)
}

/// The yellow step line of the pipeline log (Phase 4d).
///
/// stdout by decision, under the existing colour rules: `NO_COLOR` and non-TTY stdout
/// disable the escapes, so `rompatch apply -vv a b > log.txt` is a clean log.
fn step(level: u8, text: impl AsRef<str>) {
    if level >= 1 {
        println!("{}", yellow(text.as_ref()));
    }
}

/// The `-vv` extra detail: dim is not available in this yansi setup, so these are
/// plain (uncoloured) lines, which also keeps them paste-friendly in a log file.
fn detail(level: u8, text: impl AsRef<str>) {
    if level >= 2 {
        println!("  {}", text.as_ref());
    }
}

/// SHA-256 of a file, for `-vv`. Uses the library's own hasher so the number in the
/// log is the same number the verification code compares against.
fn file_hash(path: &Path) -> String {
    rompatch::xdelta::hash_file(path).unwrap_or_else(|e| format!("<unavailable: {e}>"))
}

/// Magic bytes in hex, for `-vv` and for the `--format` refusal message.
fn magic_hex(path: &Path) -> String {
    match rompatch::read_magic(path) {
        Ok(m) => rompatch::hex_bytes(&m),
        Err(e) => format!("<unreadable: {e}>"),
    }
}

/// A forced format that names a recognised-but-unpatchable format (`--format pps` /
/// `--format ups`) must be announced by *name*, which the library's generic
/// `UnsupportedFormat` string cannot do. This is the CLI composing that message from
/// the flag it parsed; the library's error stays the single decision point.
fn forced_format_note(forced: Option<rompatch::PatchFormat>) -> Option<String> {
    match forced {
        Some(f @ (rompatch::PatchFormat::Pps | rompatch::PatchFormat::Ups)) => {
            Some(format!(
                "✗ Error: --format {} is a format rompatch recognizes but cannot apply (supported: bps, ips, xdelta3).",
                f.name()
            ))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// apply
// ---------------------------------------------------------------------------

fn cmd_apply(m: &clap::ArgMatches) {
    let source = m.get_one::<String>("source").unwrap();
    let patch = m.get_one::<String>("patch").unwrap();
    let output = m.get_one::<String>("output");
    let in_place = m.get_flag("in_place");
    let expect_before = m.get_one::<String>("expect_before").cloned();

    // Decide where the bytes land. `--in-place` means "the source is the output",
    // so an -o that names a *different* file is a contradiction rather than a
    // detail we can quietly resolve (it would make --in-place a no-op, which is
    // precisely the kind of silent reinterpretation that surprises people who are
    // rewriting ROMs they cannot re-download).
    if in_place {
        if let Some(o) = output {
            if !rompatch::is_same_file(Path::new(source), Path::new(o)) {
                println!(
                    "{}",
                    red(format!(
                        "✗ Error: --in-place and -o {o:?} disagree: --in-place already means the output is the source ({source:?}). Drop one of them."
                    ))
                );
                std::process::exit(2);
            }
        }
    }

    let out_path = match output {
        Some(o) => o.clone(),
        // --in-place without -o: patch the source. Otherwise the usual
        // <source>.patched.<ext> sibling.
        None if in_place => source.clone(),
        None => default_output_path(source),
    };

    println!("{}", bold("Applying patch..."));
    println!("  Source: {source}");
    println!("  Patch:  {patch}");
    println!(
        "  Output: {}",
        if in_place {
            format!("{out_path} (in place)")
        } else {
            out_path.clone()
        }
    );
    println!();

    if in_place {
        warn_in_place_no_expect_before(expect_before.is_some(), m.get_flag("no_verify"));
    }

    let force_format = parse_format_flag(m);
    let level = verbosity(m);
    let opts = ApplyOptions {
        verify: !m.get_flag("no_verify"),
        idempotent_skip: true,
        expect_before,
        expect_after: m.get_one::<String>("expect_after").cloned(),
        in_place,
        force_format,
    };

    // `-vv` prints the inputs before the job runs: when a job fails, the log has to
    // already contain the evidence (magic, sizes), because the failure message alone
    // will not tell you which of three paths was the problem.
    step(level, "pipeline:");
    detail(level, format!("source  {} bytes  sha256 {}", file_size(source), file_hash(Path::new(source))));
    detail(level, format!("patch   {} bytes  sha256 {}  magic [{}]", file_size(patch), file_hash(Path::new(patch)), magic_hex(Path::new(patch))));
    detail(level, format!("output  {out_path}"));

    match rompatch::apply_with_options(Path::new(source), Path::new(patch), Path::new(&out_path), &opts) {
        Ok(report) => {
            step(
                level,
                format!(
                    "  format: {} ({})",
                    report.format.name(),
                    if report.format_forced { "forced" } else { "detected from magic" }
                ),
            );
            step(
                level,
                format!(
                    "  source:   {}",
                    if report.source_verified {
                        format!("verified ({})", verify_kind(&report.format))
                    } else {
                        "not verified".to_string()
                    }
                ),
            );
            if report.journal_recovered {
                step(level, "  journal:  healed <source>.xdelta-journal.tmp before patching");
            }
            if !report.skipped {
                // The staged path is printed as it happens: `<out>.part` then the
                // rename. It is the one line of this log that explains WHY a failed
                // run leaves no file, and seeing it makes the promise concrete.
                //
                // Printed honestly, though: xdelta3 --in-place does NOT stage. rxdelta
                // rewrites the file in place under its rollback journal (inode
                // preserved; only above 1 GiB of changed bytes does it fall back to a
                // temp file + rename). Naming `.part -> out` there would be a
                // fabricated promise - the 0.1.0 "full bar on a 0-byte skip" bug class.
                if report.in_place && report.format == rompatch::PatchFormat::Xdelta3 {
                    step(level, format!("  write:    in place via {out_path}.xdelta-journal.tmp (inode preserved)"));
                } else {
                    step(level, format!("  staged:   {}.part -> {out_path}", out_path));
                }
            }
            if report.journal_recovered {
                println!(
                    "{}",
                    yellow("⚠ Recovered an interrupted in-place write from its journal before patching.")
                );
            }
            if report.skipped {
                println!("{}", yellow("⊘ Patch skipped — nothing to do."));
                println!("  Format:   {}", report.format.name());
                println!("  Reason:   source already matches the patch target");
                println!("  Output:   none written (the source IS the patched ROM)");
            } else {
                println!("{}", green("✓ Patch applied successfully!"));
                println!("  Format:      {}", report.format.name());
                println!(
                    "  Output size: {} bytes{}",
                    report.output_size,
                    if report.in_place { " (source rewritten in place)" } else { "" }
                );
                println!("  Time:        {} ms", report.elapsed_ms);
                if report.source_verified {
                    println!(
                        "{}",
                        green(format!("  Source:      verified ({})", verify_kind(&report.format)))
                    );
                }
            }
            step(
                level,
                format!(
                    "  result:    {}",
                    if report.skipped {
                        "skipped, nothing written".to_string()
                    } else {
                        format!(
                            "published {} bytes in {} ms{}",
                            report.output_size,
                            report.elapsed_ms,
                            if report.in_place { " (in place)" } else { "" }
                        )
                    }
                ),
            );
            detail_engine(level, &report);
        }
        Err(e) => {
            println!("{}", red(format!("✗ Error: {e}")));
            // A `--format` disagreement is a **flag** error, not a file error, so it
            // exits 2 (the 4d answer) — a script can tell "you asked for the
            // wrong thing" from "this patch is broken". In batch the same clash is a
            // per-job failure (exit 1), because there the run as a whole is valid
            // usage; only one job was wrong.
            let usage = matches!(e, rompatch::RomPatchError::FormatMismatch { .. });
            if matches!(e, rompatch::RomPatchError::UnsupportedFormat) {
                // Names the format for `--format pps` / `--format ups`: the library's
                // generic UnsupportedFormat cannot say which one the user typed, and
                // "unrecognized" would be a lie for formats detect_format does know.
                if let Some(note) = forced_format_note(force_format) {
                    println!("{}", red(note));
                }
            }
            std::process::exit(if usage { 2 } else { 1 });
        }
    }
}

/// `-vv` engine facts, only where the engine really reports them.
fn detail_engine(level: u8, report: &rompatch::ApplyReport) {
    if level < 2 {
        return;
    }
    if let (Some(w), Some(b)) = (report.xdelta_windows, report.xdelta_written_bytes) {
        detail(level, format!("xdelta3: {w} window(s), {b} byte(s) written by the decoder"));
    }
}

/// The in-place warning (4a decision: warn loudly, do not refuse).
///
/// WHY this is worth a red line: with `--in-place` there is no second copy. rxdelta
/// checks `--expect-after` *after* the write-back, so it can tell you the result was
/// wrong but cannot undo it — only `--expect-before` stops a wrong patch before it
/// touches the file. `--no-verify` stays usable (sometimes you know your ROMs), it
/// just stops being unannounced.
fn warn_in_place_no_expect_before(has_expect_before: bool, no_verify: bool) {
    if has_expect_before {
        return;
    }
    let head = if no_verify {
        "⚠ --in-place with --no-verify: nothing is checked, and the source is the only copy."
    } else {
        "⚠ --in-place without --expect-before: a wrong patch rewrites your only copy."
    };
    println!("{}", red(head));
    println!(
        "{}",
        red("  --expect-after is verified AFTER the write, so it can report a bad result but cannot undo one.")
    );
    println!(
        "{}",
        red("  Pass --expect-before <SHA-256> to stop a mismatch before the file is touched.")
    );
    println!();
}

// ---------------------------------------------------------------------------
// batch
// ---------------------------------------------------------------------------

fn cmd_batch(m: &clap::ArgMatches) {
    let raw: Vec<String> = m
        .get_many::<String>("pair")
        .unwrap_or_default()
        .cloned()
        .collect();
    let manifest = m.get_one::<String>("manifest").cloned();

    // Jobs come from one of two places. Accepting both at once would make the
    // order of the run ambiguous (and hide a typo in a shell alias that appends
    // a pair to a manifest run), so they are mutually exclusive.
    match (&manifest, raw.is_empty()) {
        (Some(_), false) => {
            eprintln!(
                "{}",
                red("✗ Error: --manifest and positional <SOURCE> <PATCH> pairs cannot be combined; pick one.")
            );
            std::process::exit(2);
        }
        (None, true) => {
            eprintln!("{}", red("✗ Error: no <SOURCE> <PATCH> pairs given."));
            eprintln!("  Example: rompatch batch game1.rom game1.xd3 game2.rom game2.bps");
            eprintln!("  Or:      rompatch batch --manifest list.txt");
            std::process::exit(2);
        }
        _ => {}
    }

    // Output directory: optional, created on demand.
    let out_dir: Option<PathBuf> = m.get_one::<String>("output_dir").map(PathBuf::from);
    if let Some(dir) = &out_dir {
        if !dir.exists() {
            if let Err(e) = std::fs::create_dir_all(dir) {
                println!("{}", red(format!("✗ Error: could not create --output-dir {dir:?}: {e}")));
                std::process::exit(1);
            }
        } else if !dir.is_dir() {
            println!("{}", red(format!("✗ Error: --output-dir {dir:?} exists but is not a directory.")));
            std::process::exit(1);
        }
    }

    let jobs: Vec<BatchJob> = match &manifest {
        Some(file) => {
            let entries = match rompatch::load_manifest(Path::new(file)) {
                Ok(e) => e,
                Err(e) => {
                    println!("{}", red(format!("✗ Error: {e}")));
                    std::process::exit(2);
                }
            };
            entries
                .iter()
                .map(|entry| {
                    with_output(
                        BatchJob::new(
                            &entry.source,
                            &entry.patch,
                            PathBuf::from(default_output_path(&entry.source.to_string_lossy())),
                        ),
                        entry.expect_before.clone(),
                        entry.expect_after.clone(),
                    )
                })
                .collect()
        }
        None => {
            // Pair the flat positional list. clap hands us values in order, so every
            // even index is a source and the next one is its patch.
            if !raw.len().is_multiple_of(2) {
                eprintln!(
                    "{}",
                    red(format!(
                        "✗ Error: expected an even number of <SOURCE> <PATCH> values, got {} (odd).",
                        raw.len()
                    ))
                );
                eprintln!("  Example: rompatch batch game1.rom game1.xd3 game2.rom game2.bps");
                std::process::exit(2);
            }
            let pairs: Vec<(&str, &str)> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| (c[0].as_str(), c[1].as_str()))
                .collect();
            pairs
                .iter()
                .map(|(source, patch)| BatchJob::new(Path::new(source), Path::new(patch), PathBuf::from(default_output_path(source))))
                .collect()
        }
    };
    let mut jobs: Vec<BatchJob> = jobs
        .into_iter()
        .map(|job| match &out_dir {
            // Same file name, different directory.
            Some(dir) => {
                let name = job
                    .source
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "out".to_string());
                let mut j = job;
                j.output = dir.join(default_output_name(&name));
                j
            }
            None => job,
        })
        .collect();
    // `--in-place` and `--output-dir` cannot both be true: one says "the source
    // is the output", the other says "the output is somewhere else". Same
    // contradiction as `apply --in-place -o other.file`, so same treatment.
    let in_place = m.get_flag("in_place");
    if in_place && out_dir.is_some() {
        println!(
            "{}",
            red("✗ Error: --in-place and --output-dir disagree: in-place jobs write back to each source.")
        );
        std::process::exit(2);
    }
    if in_place {
        // An in-place job rewrites its own source, so its output IS the source
        // path. Applied here, after construction, so `--output-dir` stays a pure
        // output-path rewrite and the two features never fight over a job.
        for job in &mut jobs {
            job.output = job.source.clone();
        }
    }
    let threads = match m.get_one::<String>("jobs") {
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n >= 1 => Some(n),
            _ => {
                println!("{}", red(format!("✗ Error: --jobs must be a positive integer, got {v:?}")));
                std::process::exit(2);
            }
        },
        None => None,
    };

    // `--no-verify` is global, manifest hashes are per job, and the global switch
    // wins (verify: false means "hash nothing"). Saying nothing about that would be
    // the 4b bug in a new costume: a manifest that promises hashes, and a run that
    // quietly checks none of them.
    // Phase 4d: `--format` is global for the run. One typed flag cannot describe a
    // mixed manifest, so a manifest whose lines disagree with the flag has its jobs
    // *fail* (magic vs flag is decided per file by the library, exit 1 for that job)
    // — the usage check here is only that the flag spells a format we know.
    let force_format = parse_format_flag(m);
    let level = verbosity(m);

    // `-v` and live progress bars cannot share a terminal: batch runs jobs on rayon
    // workers, and step lines printed mid-run would shred the MultiProgress rows
    // (rows are pinned in input order — see batch.rs's module docs — and a println
    // between ticks breaks that). The honest answer is to refuse the combination and
    // say which flag unlocks the log.
    if level >= 1 && !m.get_flag("no_progress") {
        println!(
            "{}",
            red("✗ Error: --verbose in batch mode needs --no-progress.")
        );
        println!(
            "{}",
            red("  Step lines come from worker threads and would scramble the live progress rows.")
        );
        println!(
            "{}",
            red("  Add --no-progress to get the per-job step blocks, printed after the run in input order.")
        );
        std::process::exit(2);
    }

    if m.get_flag("no_verify") {
        let hashed = jobs
            .iter()
            .filter(|j| j.expect_before.is_some() || j.expect_after.is_some())
            .count();
        if hashed > 0 {
            println!(
                "{}",
                yellow(format!(
                    "⚠ --no-verify: {hashed} manifest hash(es) will be IGNORED; this run verifies nothing."
                ))
            );
            println!();
        }
    }

    if in_place {
        // `--in-place` is only safe when a source hash can stop a wrong patch
        // before the file is touched, so the warning is scoped to the jobs that
        // genuinely have no guard: a manifest BEFORE column guards its own line,
        // and a job with a hash needs no lecture.
        let unguarded = jobs.iter().filter(|j| j.expect_before.is_none()).count();
        if unguarded == 0 {
            println!(
                "{}",
                yellow("  All in-place jobs carry a source hash guard from the manifest.")
            );
            println!();
        }
        if unguarded > 0 {
            println!(
                "{}",
                red(format!(
                    "⚠ --in-place batch: {unguarded} of {} source(s) will be rewritten with no source hash guard.",
                    jobs.len()
                ))
            );
            println!(
                "{}",
                red("  A wrong patch cannot be rolled back afterwards; give those lines a BEFORE hash in --manifest.")
            );
            println!();
        }


    }

    let opts = BatchOptions {
        apply: ApplyOptions {
            verify: !m.get_flag("no_verify"),
            idempotent_skip: true,
            expect_before: None,
            expect_after: None,
            in_place,
            force_format,
        },
        threads,
        show_progress: !m.get_flag("no_progress"),
        // The refusal above guarantees steps are only ever collected when no bars are
        // drawing, which is what keeps the collected blocks readable.
        verbose: level >= 1,
        ..Default::default()
    };

    if let Some(f) = force_format {
        println!(
            "{}",
            yellow(format!("Forcing format {} for all {} job(s).", f.name(), jobs.len()))
        );
        println!();
    }

    let report = match rompatch::apply_batch(&jobs, &opts) {
        Ok(r) => r,
        Err(e) => {
            println!("{}", red(format!("✗ Error: {e}")));
            std::process::exit(1);
        }
    };

    // `-v`: per-job step blocks, AFTER the run and strictly in input order — the
    // engine collected them, the workers printed nothing. `results` is aligned with
    // `jobs` by construction (rayon's collect preserves input order).
    if level >= 1 {
        println!("{}", bold("\nStep logs"));
        for (job, result) in jobs.iter().zip(&report.results) {
            println!("  {}", bold(&format!("[{}] {}", result.index, job.label())));
            for s in &result.steps {
                println!("    {}", yellow(s));
            }
            if result.steps.is_empty() {
                println!("    {}", yellow("(no steps recorded)"));
            }
        }
        println!();
    }

    print_batch_report(&jobs, &report);

    if report.failed() > 0 {
        std::process::exit(1);
    }
}

/// Attach manifest hashes to a job (Phase 4b).
fn with_output(
    mut job: BatchJob,
    expect_before: Option<String>,
    expect_after: Option<String>,
) -> BatchJob {
    job.expect_before = expect_before;
    job.expect_after = expect_after;
    job
}

/// Human-readable batch summary: one row per job, in input order.
fn print_batch_report(jobs: &[BatchJob], report: &BatchReport) {
    // Progress bars already wrote one final line per job to stderr. This table
    // is the durable, copy-pasteable version (and the only output when
    // --no-progress is used or stderr is redirected).
    println!("{}", bold("\nBatch results"));

    let width = jobs
        .iter()
        .map(|j| j.label().chars().count())
        .max()
        .unwrap_or(0)
        .clamp(12, 40);

    println!(
        "  {:<width$}  {:<9} {:>6} {:>11} {:>8}",
        "SOURCE", "STATUS", "FORMAT", "SIZE", "TIME",
        width = width
    );
    println!(
        "  {:<width$}  {:<9} {:>6} {:>11} {:>8}",
        "", "------", "------", "----", "----",
        width = width
      );

    for (job, result) in jobs.iter().zip(&report.results) {
        let label = truncate(&job.label(), width);
        let status = match result.status {
            JobStatus::Applied => "applied",
            JobStatus::Skipped => "skipped",
            JobStatus::Failed => "FAILED",
        };
        let size = match result.status {
            // A skipped job writes nothing, so "—" is honest where "0 B" is not.
            JobStatus::Skipped => "—".to_string(),
            _ => rompatch::human_bytes(result.output_size),
        };
        let format = if result.status == JobStatus::Failed && result.format == rompatch::PatchFormat::Unknown {
            "—".to_string()
        } else {
            result.format.name().to_string()
        };

        println!(
            "  {:<width$}  {} {:>6} {:>11} {:>7}ms",
            label,
            status_cell(status, result.in_place),
            format,
            size,
            result.elapsed_ms,
            width = width
        );

        // An in-place job rewrites the file the row names, so the table says so in
        // the status column ("in place"). A recovered journal is reported under the
        // row instead: it means this source was torn by an earlier run, which is
        // information a collection owner needs even when this job succeeded.
        if result.journal_recovered {
            println!(
                "  {:width$}   {}",
                "",
                yellow("↳ recovered an interrupted in-place write from its journal before patching"),
                width = width
            );
        }

        // Failed jobs: show why, indented under their row.
        if let Some(err) = &result.error {
            println!("  {:width$}   {}", "", red(format!("↳ {err}")), width = width);
        }
    }

    let applied = report.applied();
    let skipped = report.skipped();
    let failed = report.failed();

    let summary = format!(
        "\n{} applied · {} skipped · {} failed · {} written · {} ms total on {} worker(s)",
        applied,
        skipped,
        failed,
        rompatch::human_bytes(report.total_bytes()),
        report.total_ms,
        report.threads_used
    );

    if failed > 0 {
        println!("{}", red(&summary));
    } else if applied > 0 {
        println!("{}", green(&summary));
    } else {
        println!("{}", yellow(&summary));
    }

}

// ---------------------------------------------------------------------------
// recover
// ---------------------------------------------------------------------------

/// Replay leftover in-place journals, without patching anything.
///
/// WHY this is a command at all: rompatch already heals a journal automatically
/// before every apply, so a *patched* file fixes itself on the next run. What it
/// cannot do is restore a file you want left alone — a ROM you want back in its
/// original state, or a source whose patch is no longer on hand. That is the case
/// this command exists for, and it is the reason we surface journals instead of
/// only replaying them silently (DESIGN.md Open Question 4).
fn cmd_recover(m: &clap::ArgMatches) {
    let sources: Vec<String> = m
        .get_many::<String>("source")
        .unwrap_or_default()
        .cloned()
        .collect();

    if sources.is_empty() {
        println!("{}", red("✗ Error: no <SOURCE> given."));
        std::process::exit(2);
    }

    let level = verbosity(m);
    println!("{}", bold(&format!("Checking {} file(s) for in-place journals...", sources.len())));

    let mut recovered = 0usize;
    let mut clean = 0usize;
    let mut failed = 0usize;

    for source in &sources {
        let path = Path::new(source);
        // `-v` prints the exact path being looked for, which is the journal filename:
        // the one piece of information a recover run needs and the default output
        // deliberately does not spell out (it is noise when the answer is "clean").
        step(level, format!("  checking: {source}.xdelta-journal.tmp"));
        match rompatch::recover_in_place(path) {
            Ok(true) => {
                recovered += 1;
                println!("  {}", green(format!("✓ {source}: journal replayed, file restored")));
                step(level, "  journal:  replayed by rxdelta, journal deleted");
            }
            Ok(false) => {
                clean += 1;
                // Not an error, and not a success either: there was nothing to do.
                println!("  {}", yellow(format!("— {source}: no journal, nothing to recover")));
            }
            Err(e) => {
                failed += 1;
                println!("  {}", red(format!("✗ {source}: {e}")));
            }
        }
    }

    let summary = format!(
        "\n{} recovered · {} clean · {} failed",
        recovered, clean, failed
    );
    if failed > 0 {
        println!("{}", red(&summary));
        // A failed recovery means the journal is still on disk and the file is
        // still torn: that is exit 1, not a green run.
        std::process::exit(1);
    }
    if recovered > 0 {
        println!("{}", green(&summary));
    } else {
        println!("{}", yellow(&summary));
    }
}

// ---------------------------------------------------------------------------
// create-bps / create-ips
// ---------------------------------------------------------------------------

fn cmd_create(m: &clap::ArgMatches, kind: &str) {
    let source = m.get_one::<String>("source").unwrap();
    let target = m.get_one::<String>("target").unwrap();
    let output = m.get_one::<String>("output");

    let out_path = match output {
        Some(o) => o.clone(),
        None => {
            let stem = Path::new(source)
                .file_stem()
                .expect("no file stem")
                .to_string_lossy();
            format!("{stem}.{kind}")
        }
    };

    let level = verbosity(m);
    let headline = format!("Creating {} patch...", kind.to_uppercase());
    println!("{}", bold(&headline));
    println!("  Source: {source}");
    println!("  Target: {target}");
    println!("  Output: {out_path}\n");

    step(level, "pipeline:");
    step(level, format!("  builder:  flips ({} bytes -> {} bytes)", file_size(source), file_size(target)));
    step(level, format!("  staged:   {out_path}"));

    let result = match kind {
        "bps" => rompatch::create_bps(Path::new(source), Path::new(target), Path::new(&out_path))
            .map(|r| (r.source_size, r.target_size, r.patch_size)),
        _ => rompatch::create_ips_file(Path::new(source), Path::new(target), Path::new(&out_path))
            .map(|r| (r.source_size, r.target_size, r.patch_size)),
    };

    match result {
        Ok((source_size, target_size, patch_size)) => {
            println!("{}", green("✓ Patch created successfully!"));
            println!("  Source size: {source_size} bytes");
            println!("  Target size: {target_size} bytes");
            println!("  Patch size:  {patch_size} bytes");
            if target_size > 0 {
                let ratio = patch_size as f64 / target_size as f64 * 100.0;
                println!("  Compression: {ratio:.2}%");
            }
            step(level, format!("  result:    {patch_size} bytes written to {out_path}"));
            // `-vv` for create: the hashes, because a patch is the artifact a
            // collection will be verified against later, and the numbers the create
            // path already knows are the cheapest ones to record at creation time.
            detail(level, format!("source sha256  {}", file_hash(Path::new(source))));
            detail(level, format!("target sha256  {}", file_hash(Path::new(target))));
            detail(level, format!("patch  sha256  {}", file_hash(Path::new(&out_path))));
            // Stated because it is true: BPS/IPS creation has no decode-back check in
            // 4d (see DESIGN.md §Phase 4d's rejected-scope note), so a create run never proved
            // the patch applies. The xdelta3 create says the same thing when asked to
            // skip its own check; saying it here is the 4b rule applied uniformly.
            println!(
                "{}",
                yellow("  note: this create path does not decode the patch back; rompatch has not proven it applies")
            );
        }
        Err(e) => {
            println!("{}", red(format!("✗ Error: {e}")));
            std::process::exit(1);
        }
    }
}

// ---------------------------------------------------------------------------
// create-xd3
// ---------------------------------------------------------------------------

/// xdelta3's default compression level (what its CLI uses when no `-N` is given).
const DEFAULT_XD3_LEVEL: u32 = 6;

/// Find xdelta3's `-0`..`-9` level flag in argv and return (argv without it, level).
///
/// Returns the default level when no flag is present. Two rules clap would have given
/// us for free, kept by hand:
///   * more than one level flag is refused (exit 2) — silent "last one wins" is how a
///     typo becomes a surprise patch, and this is the same reasoning as 4b's
///     "--manifest + positional pairs → exit 2";
///   * a level token outside the set is left in argv, so clap reports it as the
///     unknown flag it is, with clap's own message.
///
/// Only create-xd3 looks for it: `-9` is not a flag of any other subcommand, and
/// scanning only the create-xd3 path keeps apply/batch parsing untouched.
fn extract_level(args: &[String]) -> (Vec<String>, u32) {
    if args.get(1).map(|s| s.as_str()) != Some("create-xd3") {
        return (args.to_vec(), DEFAULT_XD3_LEVEL);
    }

    let mut found: Option<u32> = None;
    let mut out = Vec::with_capacity(args.len());
    // No index guard is needed: args[1] is the subcommand name, and this scanner
    // only runs for create-xd3, so args[1] can never be a level token.
    for a in args.iter() {
        let is_level = a.len() == 2
            && a.starts_with('-')
            && a.as_bytes()[1].is_ascii_digit();
        if !is_level {
            out.push(a.clone());
            continue;
        }
        // `--help` scanning already ran (wants_help), so a level token here is real.
        let level = (a.as_bytes()[1] - b'0') as u32;
        if let Some(first) = found {
            // The two-flag case: naming both is the only fix a human can act on.
            println!(
                "{}",
                red(format!(
                    "✗ Error: {a} is the second compression level flag (first was -{first}); give one level (0..=9)",
                ))
            );
            std::process::exit(2);
        }
        found = Some(level);
    }

    (out, found.unwrap_or(DEFAULT_XD3_LEVEL))
}

fn cmd_create_xd3(m: &clap::ArgMatches, level: u32) {
    let source = m.get_one::<String>("source").unwrap();
    let target = m.get_one::<String>("target").unwrap();
    let verify = !m.get_flag("no_verify");

    let out_path = match m.get_one::<String>("output") {
        Some(o) => o.clone(),
        None => {
            let stem = Path::new(source)
                .file_stem()
                .expect("no file stem")
                .to_string_lossy();
            format!("{stem}.xd3")
        }
    };

    let verbose_level = verbosity(m);
    println!("{}", bold("Creating xdelta3 patch..."));
    println!("  Source: {source}");
    println!("  Target: {target}");
    println!("  Output: {out_path}");
    println!("  Level:  -{level} (xdelta3 scale)\n");

    step(verbose_level, "pipeline:");
    step(verbose_level, format!("  encoder:  vendored xdelta3 3.2.2, LZMA secondary, level -{level}"));
    step(
        verbose_level,
        format!(
            "  verify:   {}",
            if verify { "decode the patch back with rxdelta before publishing" } else { "SKIPPED by --no-verify" }
        ),
    );
    step(verbose_level, format!("  staged:   {out_path}.part -> {out_path}"));

    let opts = rompatch::XdeltaCreateOptions { level, verify };
    let result = rompatch::create_xd3_file(
        Path::new(source),
        Path::new(target),
        Path::new(&out_path),
        &opts,
    );

    match result {
        Ok(r) => {
            println!("{}", green("✓ Patch created successfully!"));
            println!("  Source size: {} bytes", r.source_size);
            println!("  Target size: {} bytes", r.target_size);
            println!("  Patch size:  {} bytes", r.patch_size);
            if r.target_size > 0 {
                let ratio = r.patch_size as f64 / r.target_size as f64 * 100.0;
                println!("  Compression: {ratio:.2}%");
            }
            // Saying nothing here was the 0.1.0 / 4b bug class: a promise not kept
            // in silence. If the decode-back check was skipped, say so.
            if !verify {
                println!(
                    "{}",
                    yellow("  note: --no-verify — the patch was published WITHOUT decoding it back; rompatch has not proven it applies")
                );
            }
            step(verbose_level, format!("  result:    {out_path} ({} bytes)", r.patch_size));
            detail(verbose_level, format!("source sha256  {}", file_hash(Path::new(source))));
            detail(verbose_level, format!("target sha256  {}", file_hash(Path::new(target))));
            detail(verbose_level, format!("patch  sha256  {}", file_hash(Path::new(&out_path))));
        }
        Err(e) => {
            println!("{}", red(format!("✗ Error: {e}")));
            std::process::exit(1);
        }
    }
}

// ---------------------------------------------------------------------------
// colour helpers
// ---------------------------------------------------------------------------
//
// WHY these wrappers exist instead of calling `Paint::green(...)` directly:
//
// 1. yansi 1.0's `Paint` methods borrow their input (`fn green(&self) ->
//    Painted<&Self>`), so `Paint::green(format!(...))` does not compile — you
//    have to write `Paint::green(&format!(...))`. Easy to get wrong; the 0.1.0
//    CLI littered `&format!` calls around for exactly this reason.
//
// 2. yansi's default colour condition is `Condition::os_support`, which on
//    non-Windows is simply `true` — it emits ANSI escapes even when stdout is
//    redirected to a file or a pipe. Escape bytes land *inside* `{:width$}
//    padding, so a coloured "applied" is 17 bytes long while the table thinks
//    it is 7, and the whole results table shifts out of alignment. Every helper
//    here pads FIRST and colours SECOND.
//
// 3. `NO_COLOR` (https://no-color.org) and non-TTY stdout disable colour, so
//    `rompatch batch ... > results.txt` gives clean, pasteable text.

fn colors_enabled() -> bool {
    use std::io::IsTerminal;
    use std::sync::OnceLock;

    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        if let Some(value) = std::env::var_os("NO_COLOR") {
            if !value.is_empty() {
                return false;
            }
        }
        std::io::stdout().is_terminal()
    })
}

/// Apply a style, but only when colour is actually wanted.
fn styled(text: &str, style: yansi::Style) -> String {
    if colors_enabled() {
        text.paint(style).to_string()
    } else {
        text.to_string()
    }
}

fn bold(text: &str) -> String {
    styled(text, yansi::Style::new().bold())
}

fn red(text: impl AsRef<str>) -> String {
    styled(text.as_ref(), yansi::Style::new().red())
}

fn green(text: impl AsRef<str>) -> String {
    styled(text.as_ref(), yansi::Style::new().green())
}

fn yellow(text: impl AsRef<str>) -> String {
    styled(text.as_ref(), yansi::Style::new().yellow())
}

/// Fixed-width, coloured table cell: pad, then colour.
///
/// `in_place` only changes the green case: "in place" is a success that happened
/// somewhere different, so it keeps the success colour and the same column width.
/// A failed or skipped in-place job is still just failed or skipped — naming the
/// destination there would suggest something was written where nothing was.
fn status_cell(status: &str, in_place: bool) -> String {
    let text = if status == "applied" && in_place {
        "in place"
    } else {
        status
    };
    let padded = format!("{:<9}", text);
    match status {
        "applied" => green(padded),
        "skipped" => yellow(padded),
        _ => red(padded),
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn wants_help(args: &[String]) -> bool {
    if args.len() < 2 {
        return false;
    }
    args.iter().any(|a| a == "--help" || a == "-h")
}

fn print_help(args: &[String]) {
    match args.get(1).map(|s| s.as_str()) {
        Some("apply") => println!("{APPLY_HELP}"),
        Some("batch") => println!("{BATCH_HELP}"),
        Some("recover") => println!("{RECOVER_HELP}"),
        Some("create-bps") => println!("{CREATE_BPS_HELP}"),
        Some("create-ips") => println!("{CREATE_IPS_HELP}"),
        Some("create-xd3") => println!("{CREATE_XD3_HELP}"),
        _ => println!("{MAIN_HELP}"),
    }
}

/// `<source>.patched.<ext>` — the single-file default, also used per job.
fn default_output_path(source: &str) -> String {
    format!("{}.patched.{}", stem_of(source), ext_of(source))
}

/// Same as [`default_output_path`] but without the directory part, so the name
/// can be dropped into `--output-dir`.
fn default_output_name(source: &str) -> String {
    let path = Path::new(source);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| source.to_string());
    // Re-run the helpers on the bare file name so a path like `./a.rom` does not
    // produce `./a.patched.rom` inside the output directory.
    default_output_path(&name)
}

/// Size of a file for `-vv`, with an honest placeholder when it is unreadable
/// (a `-vv` log that skips a number is more useful than one that aborts).
fn file_size(path: &str) -> String {
    match std::fs::metadata(path) {
        Ok(md) => md.len().to_string(),
        Err(e) => format!("<unreadable: {e}>"),
    }
}

fn stem_of(source: &str) -> String {
    Path::new(source)
        .file_stem()
        .expect("no file stem")
        .to_string_lossy()
        .into_owned()
}

fn ext_of(source: &str) -> String {
    Path::new(source)
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Which verification actually ran, per format (the old output claimed CRC32 for
/// xdelta3, which was wrong — xdelta3 verification is SHA-256).
fn verify_kind(format: &rompatch::PatchFormat) -> &'static str {
    match format {
        rompatch::PatchFormat::Bps => "CRC32",
        rompatch::PatchFormat::Xdelta3 => "SHA-256",
        _ => "n/a",
    }
}

fn truncate(s: &str, max: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max {
        s.to_string()
    } else {
        let mut out: String = chars[..max.saturating_sub(1)].iter().collect();
        out.push('…');
        out
    }
}
