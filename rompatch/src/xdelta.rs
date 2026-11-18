//! xdelta3 (VCDIFF) patch application with verification.
//!
//! Uses the `rxdelta` library (from the rxdelta3 project) which handles
//! LZMA decompression natively and streams the output in 64MiB windows
//! (peak memory is bounded by the largest window, not the total target size).
//!
//! Phase 3: streams to disk instead of buffering in RAM, and writes through a
//! staged temp file (`output::TempOutput`) so a skipped or failed apply can
//! never leave a 0-byte or half-written ROM behind.

use std::io::Write;
use std::path::Path;
use thiserror::Error;

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use rxdelta::checksum::Checksum;

use crate::output::TempOutput;

/// Errors that can occur when applying an xdelta3 patch.
///
/// Maps the raw `rxdelta::Error` variants to descriptive messages so users
/// get actionable diagnostics instead of cryptic strings like
/// "invalid vcdiff data: bad magic".
#[derive(Debug, Error)]
pub enum XdeltaError {
    /// I/O error (file not found, permission denied, etc.)
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The patch file has invalid VCDIFF structure (bad magic, corrupted data, etc.)
    #[error("Invalid VCDIFF patch: {0}")]
    InvalidVcdiff(String),

    /// The patch uses a feature rxdelta can't decode (e.g. unknown opcodes)
    #[error("Unsupported VCDIFF feature: {0}")]
    UnsupportedFeature(String),

    /// Target window CRC32 mismatch (patched data doesn't match expected checksum)
    #[error("Target checksum mismatch: expected {expected:08X}, got {actual:08X}")]
    TargetChecksumMismatch { expected: u32, actual: u32 },

    /// File-level hash mismatch (source/output verification failed)
    #[error("File hash mismatch ({phase}): expected {expected}, got {actual} ({algo})")]
    FileChecksumMismatch {
        phase: String,
        algo: String,
        expected: String,
        actual: String,
    },

    /// In-place rollback failed (rare — only for in-place applies)
    #[error("Rollback failed: {reason}; journal preserved at {journal}")]
    InPlaceRollback { reason: String, journal: String },

    /// Invalid hex string (for --expect-before/--expect-after)
    #[error("Invalid hex string: {0}")]
    InvalidHex(String),

    /// Patch **creation** failed (Phase 4c). The encoder lives in the vendored xdelta3
    /// C library, so its failures are not VCDIFF-decoding failures and must not be
    /// dressed up as one: they get their own variant, carrying the message the
    /// `xdelta_create` layer built.
    #[error("xdelta3 create failed: {0}")]
    Encode(String),
}

impl XdeltaError {
    /// Wrap an error with a file context so the user knows which file triggered it.
    ///
    /// Example: `XdeltaError::InvalidVcdiff("bad magic".into()).with_context("update.xd3")`
    /// produces: `Invalid VCDIFF patch: bad magic (in "update.xd3")`
    pub fn with_context(self, filename: &str) -> Self {
        match self {
            e @ XdeltaError::Io(_) => e,
            XdeltaError::InvalidVcdiff(msg) => {
                XdeltaError::InvalidVcdiff(format!("{} (in \"{}\")", msg, filename))
            }
            XdeltaError::UnsupportedFeature(msg) => {
                XdeltaError::UnsupportedFeature(format!("{} (in \"{}\")", msg, filename))
            }
            XdeltaError::TargetChecksumMismatch { expected, actual } => {
                XdeltaError::TargetChecksumMismatch { expected, actual }
            }
            XdeltaError::FileChecksumMismatch { phase, algo, expected, actual } => {
                XdeltaError::FileChecksumMismatch {
                    phase: format!("{} (in \"{}\")", phase, filename),
                    algo,
                    expected,
                    actual,
                }
            }
            XdeltaError::InPlaceRollback { reason, journal } => {
                XdeltaError::InPlaceRollback { reason, journal }
            }
            XdeltaError::InvalidHex(msg) => XdeltaError::InvalidHex(msg),
            // A create failure already names the operation; appending the target file
            // name would read as if it happened while applying. Keep it as-is.
            XdeltaError::Encode(msg) => XdeltaError::Encode(msg),
        }
    }
}

/// Map a raw `rxdelta::Error` to our human-readable `XdeltaError`.
///
/// This is the key piece — instead of blindly calling `.to_string()` on the
/// underlying error, we match on the actual variant so we can present the
/// user with a clear, actionable message.
impl From<rxdelta::Error> for XdeltaError {
    fn from(e: rxdelta::Error) -> Self {
        match e {
            rxdelta::Error::Io(io_err) => XdeltaError::Io(io_err),
            rxdelta::Error::Format(msg) => XdeltaError::InvalidVcdiff(msg.to_string()),
            rxdelta::Error::Unsupported(msg) => XdeltaError::UnsupportedFeature(msg.to_string()),
            rxdelta::Error::ChecksumMismatch { expected, actual } => {
                XdeltaError::TargetChecksumMismatch { expected, actual }
            }
            rxdelta::Error::FileChecksumMismatch { phase, algo, expected, actual } => {
                XdeltaError::FileChecksumMismatch {
                    phase: phase.to_string(),
                    algo: algo.to_string(),
                    expected,
                    actual,
                }
            }
            rxdelta::Error::InPlaceRollback { reason, journal } => {
                XdeltaError::InPlaceRollback { reason, journal }
            }
        }
    }
}

/// Options for `apply_xdelta3()`.
#[derive(Debug, Clone)]
pub struct XdeltaOptions {
    /// If true, verify the source hash (requires `expect_before`).
    pub verify_source: bool,
    /// If true, verify the output hash (requires `expect_after`).
    pub verify_output: bool,
    /// If true, skip applying if source already matches target.
    pub idempotent_skip: bool,
    /// Expected source hash (SHA-256, 32 bytes).
    pub expect_before: Option<Vec<u8>>,
    /// Expected output hash (SHA-256, 32 bytes).
    pub expect_after: Option<Vec<u8>>,
    /// Caller-owned progress bar (batch mode).
    ///
    /// When `Some`, this bar is used as-is and its lifecycle is the caller's
    /// business — batch mode created it up front so its row can stay pinned in
    /// input order. When `None`, `apply_xdelta3()` creates and owns its own bar.
    ///
    /// `ProgressBar` is an `Arc` internally, so the clone shares state with the
    /// caller's handle.
    pub progress: Option<ProgressBar>,
    /// Rewrite `source` in place (Phase 4a `--in-place`) instead of staging
    /// `<out>.part` and renaming onto `out`.
    ///
    /// This calls `rxdelta::apply_paths_in_place_verified()`: it decodes every
    /// window while the source is still untouched, journals the original bytes of
    /// the ranges it is about to overwrite into `<source>.xdelta-journal.tmp`,
    /// fsyncs that journal, and only then rewrites those ranges in place (any
    /// write failure replays the journal). Because it rewrites the file itself,
    /// the **inode survives** — hard links see the patched bytes. If the patch
    /// changes more than `DEFAULT_IN_PLACE_THRESHOLD` (1 GiB) of bytes, rxdelta
    /// falls back to rendering a full temp file and renaming it over the source,
    /// which does replace the inode.
    ///
    /// Only ever set when `out` and `source` are the same file; `apply_xdelta3()`
    /// does not re-check that, `apply_inner()` decides it once via
    /// `output::same_file()`.
    pub in_place: bool,
}

impl Default for XdeltaOptions {
    fn default() -> Self {
        XdeltaOptions {
            verify_source: false,
            verify_output: false,
            idempotent_skip: true,
            expect_before: None,
            expect_after: None,
            progress: None,
            in_place: false,
        }
    }
}

/// Report returned by [`apply_xdelta3`].
#[derive(Debug)]
pub struct XdeltaReport {
    /// True if the patch was applied, false if skipped (source already matches target).
    pub applied: bool,
    /// Output size in bytes (0 if skipped).
    pub output_size: u64,
    /// Number of windows in the patch.
    pub windows: u64,
    /// Bytes actually written. In in-place mode this is the changed slots only,
    /// which is why it is reported separately from `output_size`.
    pub written_bytes: u64,
    /// True when `source` itself was rewritten (in-place mode).
    pub in_place: bool,
}

/// Apply an xdelta3 (VCDIFF) patch to a source ROM with verification.
///
/// Streams the output to a staged temp file (renamed onto `out` only on
/// success), so a skipped or failed apply leaves the destination untouched.
///
/// Uses `rxdelta::apply_paths_verified()` to:
/// 1. Verify the source ROM hash before applying (if `verify_source` and `expect_before` set)
/// 2. Apply the patch (streaming to disk)
/// 3. Verify the output hash after applying (if `verify_output` and `expect_after` set)
/// 4. Optionally skip if source already matches target (if `idempotent_skip` and `expect_after` set)
///
/// # Arguments
/// * `source` - Path to the source ROM file
/// * `patch` - Path to the .xd3 patch file
/// * `out` - Path to write the patched output
/// * `opts` - Options for verification and skip behavior
///
/// # Returns
/// A `Result<XdeltaReport, XdeltaError>` with the application stats.
pub fn apply_xdelta3(
    source: &Path,
    patch: &Path,
    out: &Path,
    opts: &XdeltaOptions,
) -> Result<XdeltaReport, XdeltaError> {
    // Build the ApplyOptions for rxdelta
    let apply_opts = rxdelta::ApplyOptions {
        verify_checksums: true,
        max_window_size: rxdelta::DEFAULT_MAX_WINDOW,
        idempotent_skip: opts.idempotent_skip,
    };

    // Determine which hashes to use
    let expect_before = if opts.verify_source {
        opts.expect_before.as_deref()
    } else {
        None
    };

    let expect_after = if opts.verify_output || opts.idempotent_skip {
        opts.expect_after.as_deref()
    } else {
        None
    };

    // ---- in-place branch (Phase 4a) ----------------------------------------
    //
    // Kept separate from the staged path rather than folded into it, because the
    // two have genuinely different shapes:
    //
    //   * `apply_paths_in_place_verified()` takes *paths*, not a writer, so there
    //     is no `wrap_write()` hook to feed a bar. Claiming byte progress here
    //     would mean faking it — the same class of lie as the 0.1.0 "100 % bar on
    //     a 0-byte skip". Instead the row shows the patch's target size plus a
    //     spinner, which is honest: we know how much work there is, not how far
    //     along we are.
    //   * We must NOT read the patch into a Vec just to get `delta_target_len()`:
    //     that costs a full copy of the patch for no benefit. `scan_layout()` on
    //     an mmap of the delta is the cheap header-only scan rxdelta itself uses.
    if opts.in_place {
        let layout = {
            let delta_map = rxdelta::io::MappedFile::open(patch)
                .map_err(|e| XdeltaError::from(e).with_context(patch.to_string_lossy().as_ref()))?;
            rxdelta::scan_layout(delta_map.as_bytes(), apply_opts.max_window_size)
                .map_err(|e| XdeltaError::from(e).with_context(patch.to_string_lossy().as_ref()))?
        };

        // Bar handling as in the staged path, but with no byte feed.
        //
        // A caller-owned row belongs to batch mode: we only tell it how much work
        // there is (length) and leave its style and message alone, so batch keeps
        // the spinner animating and writes the final row text itself. Overwriting
        // a batch row's style with a byte bar would render `0 B / 1.00 MiB` on a
        // job that really ran. We only ever animate a bar we own.
        let owns_bar = opts.progress.is_none();
        let bar = match opts.progress.clone() {
            Some(b) => b,
            None => ProgressBar::with_draw_target(
                Some(layout.target_len),
                ProgressDrawTarget::stderr(),
            ),
        };
        bar.set_length(layout.target_len);
        if owns_bar {
            bar.set_style(bar_style());
            bar.set_message(format!(
                "Patching in place ({} of {} window(s) changed)...",
                layout.changed_windows, layout.windows.len()
            ));
        }

        let outcome = rxdelta::apply_paths_in_place_verified(
            source,
            patch,
            &apply_opts,
            rxdelta::ChecksumAlgo::Sha256,
            expect_before,
            expect_after,
        );

        return match outcome {
            Ok(rxdelta::InPlaceOutcome::Applied { stats, checksums }) => {
                if owns_bar {
                    // Abandon, not finish: `finish()` would snap the position to
                    // the length, and we never fed the bar, so that would be a
                    // fabricated bar (gotcha 10).
                    bar.abandon();
                }

                #[cfg(debug_assertions)]
                {
                    eprintln!(
                        "xdelta3: in-place apply of {} bytes ({} written, {} pure-copy window(s) skipped). source_hash={:?} output_hash={:?}",
                        stats.target_len,
                        stats.written_bytes,
                        stats.skipped_windows,
                        checksums.before.as_ref().map(|h| rxdelta::encode_hex(h)),
                        checksums.after.as_ref().map(|h| rxdelta::encode_hex(h)),
                    );
                }
                let _ = &checksums;

                Ok(XdeltaReport {
                    applied: true,
                    output_size: stats.target_len,
                    windows: stats.windows,
                    written_bytes: stats.written_bytes,
                    in_place: true,
                })
            }
            Ok(rxdelta::InPlaceOutcome::Skipped { source_checksum }) => {
                if owns_bar {
                    bar.unset_length();
                    bar.set_style(text_style());
                    bar.abandon_with_message("Skipped: source already matches target");
                }

                #[cfg(debug_assertions)]
                {
                    eprintln!(
                        "xdelta3: in-place skipped (source already matches target). source_hash={}",
                        rxdelta::encode_hex(&source_checksum)
                    );
                }
                let _ = &source_checksum;

                Ok(XdeltaReport {
                    applied: false,
                    output_size: 0,
                    windows: 0,
                    written_bytes: 0,
                    in_place: true,
                })
            }
            // Two failure shapes here, and they must not be confused:
            //
            //   * A **pre-check** failure (bad `expect_before`, undecodable patch,
            //     bad window checksum) happens before a single byte is written:
            //     the source is still the original.
            //   * A **post-write** `expect_after` mismatch happens *after* the
            //     write-back succeeded (rxdelta verifies the output hash by
            //     re-reading the file). The journal is already consumed, so the
            //     source now holds the patched-but-unexpected content. That is
            //     rxdelta's documented post-verify contract; it is why `--in-place`
            //     without `--expect-before` is warned about loudly in the CLI.
            Err(e) => Err(XdeltaError::from(e).with_context(patch.to_string_lossy().as_ref())),
        };
    }

    // Read the patch to get the target size for the progress bar.

    // Read the patch to get the target size for the progress bar.
    let patch_data = std::fs::read(patch)?;
    let target_len = rxdelta::decoder::delta_target_len(&patch_data, rxdelta::DEFAULT_MAX_WINDOW)
        .map_err(|e| {
            XdeltaError::InvalidVcdiff(e.to_string()).with_context(patch.to_string_lossy().as_ref())
        })?;

    // Progress bar: borrowed from the caller (batch mode) or created for
    // ourselves (single-file CLI). `owns_bar` decides who finishes it.
    //
    // A caller-owned row belongs to the batch layout: one line per job, with a
    // label chosen by batch mode. So we only tell that bar *how much work there
    // is* (length) and give it a single-line bar template — never a two-line
    // template (a `\n` would split one job across two rows) and never its own
    // message (that would overwrite the job label).
    let owns_bar = opts.progress.is_none();
    let bar = match opts.progress.clone() {
        Some(b) => {
            b.set_length(target_len);
            b.set_style(compact_bar_style());
            b
        }
        None => {
            let b = ProgressBar::new(target_len);
            b.set_style(bar_style());
            b.set_message("Patching...");
            b
        }
    };

    // Staged output: nothing is created until rxdelta writes its first byte.
    // This is what fixes the 0-byte-on-skip bug — a Skipped outcome writes
    // nothing, so no file is ever created, and `rollback()` is a no-op.
    let mut staged = TempOutput::new(out);

    // Feed the bar from real writes (`wrap_write` intercepts every `write()`
    // call). Without this the bar would sit at 0 B and then snap to full on
    // finish, which is how the 0.1.0 skip bug looked "100 % complete".
    // The wrap borrows `staged` mutably, so it is scoped in its own block and
    // closed before we finish()/rollback() the staged file.
    let outcome = {
        let mut writer = bar.wrap_write(&mut staged);
        let result = rxdelta::apply_paths_verified(
            Some(source),
            patch,
            &mut writer,
            rxdelta::ChecksumAlgo::Sha256,
            expect_before,
            expect_after,
            &apply_opts,
        );
        // Flush the progress-wrapped writer into the staged file, then end the
        // borrow so `staged` is free to publish or discard.
        let flushed = writer.flush();
        drop(writer);

        match result {
            Ok(outcome) => match flushed {
                Ok(()) => Ok(outcome),
                Err(io_err) => Err(XdeltaError::Io(io_err)),
            },
            Err(e) => {
                // rxdelta already streamed bytes to disk before dying: delete them.
                staged.rollback();
                Err(XdeltaError::from(e).with_context(patch.to_string_lossy().as_ref()))
            }
        }
    };

    match outcome {
        Ok(rxdelta::ApplyOutcome::Applied { stats, checksums }) => {
            // Publish: flush + fsync + atomic rename onto `out`.
            staged.finish().map_err(|e| {
                staged.rollback();
                XdeltaError::Io(e)
            })?;

            if owns_bar {
                bar.finish();
            }

            #[cfg(debug_assertions)]
            {
                let before_hex = checksums.before.as_ref().map(|h| rxdelta::encode_hex(h));
                let after_hex = checksums.after.as_ref().map(|h| rxdelta::encode_hex(h));
                eprintln!(
                    "xdelta3: applied {} bytes, {} windows. source_hash={:?} output_hash={:?}",
                    stats.target_len,
                    stats.windows,
                    before_hex,
                    after_hex
                );
            }
            // Silence unused variable warning in release builds (only used in debug)
            let _ = &checksums;

            Ok(XdeltaReport {
                applied: true,
                output_size: stats.target_len,
                windows: stats.windows,
                written_bytes: stats.target_len,
                in_place: false,
            })
        }
        Ok(rxdelta::ApplyOutcome::Skipped { source_checksum }) => {
            // The source already IS the patched ROM: nothing was written, so we
            // deliberately create no output file at all (bug #1, fixed).
            staged.rollback();

            if owns_bar {
                // Abandon, not finish: indicatif's default `finish()` snaps the
                // position to the length, which is how a 0-byte job used to
                // render as a 100 % complete bar.
                bar.unset_length();
                bar.set_style(text_style());
                bar.abandon_with_message("Skipped: source already matches target");
            }

            #[cfg(debug_assertions)]
            {
                let hash_hex = rxdelta::encode_hex(&source_checksum);
                eprintln!("xdelta3: skipped (source already matches target). source_hash={}", hash_hex);
            }
            // Silence unused variable warning in release builds (only used in debug)
            let _ = &source_checksum;

            Ok(XdeltaReport {
                applied: false,
                output_size: 0,
                windows: 0,
                written_bytes: 0,
                in_place: false,
            })
        }
        Err(e) => Err(e),
    }
}

fn bar_style() -> ProgressStyle {
    ProgressStyle::default_bar()
        .template("{msg}\n{bar:60} {bytes}/{total_bytes} ({eta})")
        .expect("valid xdelta3 progress template")
        .progress_chars("█▓▒░")
}

fn text_style() -> ProgressStyle {
    ProgressStyle::with_template("{msg}").expect("valid text template")
}

/// Single-line bar used when the row is owned by batch mode (one row per job).
fn compact_bar_style() -> ProgressStyle {
    ProgressStyle::with_template("{msg} {bar:30} {bytes}/{total_bytes}")
        .expect("valid compact progress template")
        .progress_chars("█▓▒░")
}

/// Parse a hex string into a byte vector.
///
/// Used to parse `--expect-before` and `--expect-after` CLI arguments.
pub fn parse_hex(hash: &str) -> Result<Vec<u8>, XdeltaError> {
    rxdelta::checksum::decode_hex(hash).ok_or_else(|| XdeltaError::InvalidHex(hash.to_string()))
}

/// Compute the SHA-256 hash of a file.
///
/// Useful for generating the `--expect-before` and `--expect-after` values.
pub fn hash_file(path: &Path) -> Result<String, XdeltaError> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;

    let mut hash = rxdelta::Sha256::new();
    hash.update(&data);
    let digest = hash.digest();

    Ok(rxdelta::encode_hex(&digest))
}
