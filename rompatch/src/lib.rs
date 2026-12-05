//! rompatch — Delta-patching utility for retro ROMs.
//!
//! Library core. See `rompatch-cli` for the command-line interface.

use std::io::Read;
use std::path::Path;
use std::time::Instant;
use thiserror::Error;

pub mod archive;
pub mod batch;
pub mod manifest;
pub mod bps;
pub(crate) mod output;
pub mod ips;
pub mod xdelta;
pub mod xdelta_create;

pub use batch::{
    apply_batch, apply_batch_with_progress, human_bytes, BatchJob, BatchOptions, BatchReport,
    BatchResult, JobStatus,
};
pub use manifest::{load_manifest, parse_manifest, ManifestEntry};
pub use ips::apply_ips;
pub use xdelta::{apply_xdelta3, XdeltaOptions, XdeltaReport};
/// rxdelta's journal filename suffix (`IN_PLACE_JOURNAL_SUFFIX`), re-exported so a
/// caller can name `<source>.xdelta-journal.tmp` without depending on rxdelta.
///
/// Added for 4d's `recover -v` line, which prints the journal path it is checking.
/// Re-exported from rxdelta's own constant on purpose: two definitions of "the
/// journal" is how a healing tool starts looking for a file the writer never creates
/// (see `output::journal_path_for`, which uses the same constant).
pub use rxdelta::IN_PLACE_JOURNAL_SUFFIX;

/// Supported patch formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchFormat {
    Bps,
    Pps,
    Xdelta3,
    Ips,
    Ups,
    Unknown,
}

/// Tokens accepted by `--format` (CLI) and [`PatchFormat::from_flag`].
///
/// `xd3` is in the list because it is the scene's extension for VCDIFF patches and the
/// name of our own `create-xd3` subcommand; `pps` and `ups` are accepted **as tokens**
/// and refused later, because `--format` forces a format, it does not add support for
/// one (4d decision: a flag must not quietly become a feature promise).
pub const FORMAT_FLAG_VALUES: [&str; 6] = ["bps", "ips", "xdelta3", "xd3", "pps", "ups"];

impl PatchFormat {
    /// Parse a `--format` token: case-insensitive, `xd3` is an alias for `xdelta3`.
    /// `None` for anything else, so the CLI can print the accepted set itself.
    pub fn from_flag(value: &str) -> Option<PatchFormat> {
        match value.to_ascii_lowercase().as_str() {
            "bps" => Some(PatchFormat::Bps),
            "pps" => Some(PatchFormat::Pps),
            "xdelta3" | "xd3" => Some(PatchFormat::Xdelta3),
            "ips" => Some(PatchFormat::Ips),
            "ups" => Some(PatchFormat::Ups),
            _ => None,
        }
    }

    /// Return the display name of the format.
    pub fn name(&self) -> &'static str {
        match self {
            PatchFormat::Bps => "BPS",
            PatchFormat::Pps => "PPS",
            PatchFormat::Xdelta3 => "xdelta3",
            PatchFormat::Ips => "IPS",
            PatchFormat::Ups => "UPS",
            PatchFormat::Unknown => "Unknown",
        }
    }
}

/// Errors returned by the rompatch library.
#[derive(Debug, Error)]
pub enum RomPatchError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Unsupported or unrecognized patch format")]
    UnsupportedFormat,
    #[error("Flips error: {0}")]
    Flips(#[from] flips::Error),
    #[error("Source CRC32 mismatch: expected {expected:08X}, got {computed:08X}")]
    SourceCrcMismatch { expected: u32, computed: u32 },
    #[error("Patch is invalid or malformed")]
    InvalidPatch,
    #[error("Patch does not match the source ROM")]
    SourceMismatch,
    #[error("Xdelta error: {0}")]
    Xdelta(#[from] xdelta::XdeltaError),
    /// Guard against patching a file onto itself **when `--in-place` was not asked for**.
    ///
    /// WHY this still exists: the streaming xdelta3 path memory-maps the source,
    /// and opening the output first would truncate the very file we are about to
    /// read — which in 0.1.0 turned `apply game.rom patch.xd3 -o game.rom` into a
    /// 0-byte ROM plus a misleading "invalid VCDIFF patch" message. Refusing is
    /// still the right default, because the safe in-place paths (rxdelta's
    /// journal, or a staged rename) only run when the caller explicitly asks for
    /// them. See DESIGN.md §Phase 4a.
    #[error(
        "output path is the same file as the source ({path}); \
         add --in-place to rewrite it safely, or choose a different output"
    )]
    SourceIsOutput { path: String },
    /// A `<source>.xdelta-journal.tmp` was found whose source file no longer
    /// exists, so the interrupted in-place write cannot be undone.
    #[error(
        "in-place journal {journal} exists but its source file is missing; \
         the original content cannot be restored"
    )]
    JournalOrphaned { journal: String },
    /// Batch-level failure (pool creation, etc.). Individual job errors stay
    /// inside `BatchResult::error` so one bad patch cannot abort a run.
    #[error("Batch error: {0}")]
    Batch(String),
    /// A batch manifest could not be parsed. Named by line number, because the
    /// point of a manifest is that it is a *file* a human edits: "line 7" is the
    /// only useful coordinate.
    #[error("Manifest error (line {line}): {reason}")]
    Manifest { line: usize, reason: String },
    /// SHA-256 verification of a file the manifest asked us to check.
    ///
    /// WHY a dedicated variant: `--expect-before/--expect-after` used to be inert
    /// for BPS/IPS (only the xdelta3 path hashed anything), so a manifest written
    /// for a mixed collection silently verified *nothing* for the non-xdelta jobs.
    /// `phase` is "source" or "output" so the message says which file is wrong.
    #[error("{phase} SHA-256 mismatch: expected {expected}, got {actual}")]
    HashMismatch {
        phase: &'static str,
        expected: String,
        actual: String,
    },
    /// `--format X` was given and the patch's magic bytes say Y.
    ///
    /// WHY a refusal and not a warning: `--format` exists for patches the magic *cannot*
    /// describe (extensionless, renamed, headerless fixtures) — not as a licence to hand
    /// a `.bps` to the VCDIFF engine. A disagreement is a human error about flags, and the
    /// only useful message names **both** formats. The job is refused before a single byte
    /// is written, so a refusal is inert: no output, no journal touched.
    #[error(
        "--format {forced} disagrees with the patch: it is {detected} (magic {magic}); \
         refusing. Drop --format, or point at the file you meant."
    )]
    FormatMismatch {
        forced: &'static str,
        detected: &'static str,
        magic: String,
    },
    /// The output file already exists. Found in the 2026-12-03 audit: a
    /// successful apply used to silently replace a pre-existing target while
    /// the docs promised "never clobbered". Now the job is refused before a
    /// single byte is written; the caller opts in to replace it.
    #[error(
        "output {path} already exists; refusing to overwrite. \
         Pass --overwrite (CLI) or set allow_overwrite (library) to replace it."
    )]
    ExistingOutput { path: String },
    /// A `.zip` input could not be used, or a `.zip` output could not be built.
    ///
    /// Also the refusal for an ambiguous archive (more than one candidate file):
    /// `reason` lists the names, because guessing which ROM the user meant is
    /// exactly the failure class this tool is designed against.
    #[error("{path}: {reason}")]
    Archive { path: String, reason: String },
}

/// Options for [`apply_with_options`].
#[derive(Debug, Clone)]
pub struct ApplyOptions {
    /// If false, skip hash verification entirely (faster).
    pub verify: bool,
    /// If true, skip applying if source already matches target (xdelta3 only).
    pub idempotent_skip: bool,
    /// Expected source hash (SHA-256 hex string). If None, not verified.
    pub expect_before: Option<String>,
    /// Expected output hash (SHA-256 hex string). If None, not verified.
    pub expect_after: Option<String>,
    /// Allow the output to *be* the source (Phase 4a `--in-place`).
    ///
    /// Semantics: this does not redirect the output anywhere — it says "yes,
    /// `out` may be the same file as `source`, and I understand how it will be
    /// rewritten". When `out` and `source` are the same file, rompatch uses the
    /// format's safe in-place path; when they differ it writes normally. When
    /// this is false and they *are* the same file, the job is refused with
    /// [`RomPatchError::SourceIsOutput`] instead of corrupting the source.
    pub in_place: bool,
    /// Force the patch format and skip detection (Phase 4d `--format <fmt>`).
    ///
    /// `None` (the default) means today's behaviour: detect from magic bytes.
    /// `Some(f)` is honoured **only when the magic agrees or says nothing**:
    ///   * magic unrecognised / too short → the forced format runs (this is the
    ///     flag's reason for existing: a renamed, extensionless, headerless file);
    ///   * magic names the same format → the forced format runs, and the report's
    ///     `format_forced` is true;
    ///   * magic names a **different** format → [`RomPatchError::FormatMismatch`],
    ///     refused before anything is opened.
    ///
    /// Magic is always read, even when forced. Skipping it would turn a typo in a
    /// collection script into a wrong ROM with a green check mark, which is the
    /// failure class this project has been designed against since 0.1.0.
    pub force_format: Option<PatchFormat>,
    /// Allow the job to **replace a pre-existing output file**. The 2026-12-03
    /// audit turned silent clobbering into a refusal; this is the opt-in
    /// (`--overwrite` in the CLI). `in_place` is exempt by construction — there
    /// the output *is* the source and must exist.
    pub allow_overwrite: bool,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        ApplyOptions {
            verify: true,
            idempotent_skip: true,
            expect_before: None,
            expect_after: None,
            in_place: false,
            force_format: None,
            allow_overwrite: false,
        }
    }
}

/// Report returned by [`apply_with_options`].
#[derive(Debug)]
pub struct ApplyReport {
    pub format: PatchFormat,
    pub output_size: u64,
    pub elapsed_ms: u64,
    pub source_verified: bool,
    pub skipped: bool,
    /// True when the source file itself was rewritten (Phase 4a `--in-place`).
    pub in_place: bool,
    /// True when a `<source>.xdelta-journal.tmp` left by an interrupted run was
    /// replayed before this job started — i.e. the source was torn, healed, and
    /// only then patched. The CLI prints a warning for these.
    pub journal_recovered: bool,
    /// True when the format came from [`ApplyOptions::force_format`] and not from the
    /// magic bytes. Reported so a log can tell "detected" from "declared": the bytes
    /// are the same, the provenance of the decision is not.
    pub format_forced: bool,
    /// VCDIFF window count, `Some` only on the xdelta3 path (Phase 4d `-vv`).
    ///
    /// Format-specific by design: `-vv` prints real engine facts, and inventing an
    /// equivalent for BPS/IPS (formats with no window concept) is how a verbose log
    /// starts lying.
    pub xdelta_windows: Option<u64>,
    /// Bytes the decoder actually wrote (differs from `output_size` when the target
    /// reuses source bytes). `Some` only on the xdelta3 path.
    pub xdelta_written_bytes: Option<u64>,
    /// Name of the ROM inside the source `.zip`, when the source was an archive.
    pub source_entry: Option<String>,
    /// Name of the patch inside the patch `.zip`, when the patch was an archive.
    pub patch_entry: Option<String>,
    /// True when the output was written as a new `.zip`. `output_size` is still
    /// the size of the patched ROM itself; `archive_size` is the zip's.
    pub output_zipped: bool,
    /// Size of the published `.zip`, `Some` only when `output_zipped`.
    pub archive_size: Option<u64>,
}

/// The leading bytes of a patch file, for detection and for `-vv` logging.
///
/// Public because `-vv` prints them in hex: when a `--format` refusal happens, the
/// magic bytes are the evidence, and a log without the evidence is an anecdote.
///
/// Signatures matched by [`classify_magic`]: `BPS1` → BPS · `PPS1` → PPS ·
/// `D6 C3 C4` → xdelta3 (VCDIFF) · `PATCH` → IPS · `UPS` → UPS.
///
/// A `.zip` patch is looked into: the magic is that of the patch file inside it
/// (see [`archive::select_entry`]), so detection, `--format` and batch all treat
/// a zipped patch exactly like a loose one.
pub fn read_magic(patch: &Path) -> Result<Vec<u8>, RomPatchError> {
    if archive::is_zip(patch) {
        return archive::entry_prefix(patch, archive::EntryRole::Patch, 8);
    }
    let mut f = std::fs::File::open(patch)?;
    let mut magic = [0u8; 8];
    let n = f.read(&mut magic)?;
    Ok(magic[..n].to_vec())
}

/// Name the format a magic-byte prefix identifies, `None` when it identifies nothing.
///
/// The `n < 4` rule is preserved verbatim from v0.1: a 3-byte file is not a patch we
/// can name (a bare `D6 C3 C4` with no following header is not a decodable VCDIFF),
/// and silently accepting it would change Phase 2's tested behaviour.
pub fn classify_magic(magic: &[u8]) -> Option<PatchFormat> {
    if magic.len() < 4 {
        return None;
    }
    if magic.starts_with(b"BPS1") {
        Some(PatchFormat::Bps)
    } else if magic.starts_with(b"PPS1") {
        Some(PatchFormat::Pps)
    } else if magic.starts_with(&[0xD6, 0xC3, 0xC4]) {
        Some(PatchFormat::Xdelta3)
    } else if magic.starts_with(b"PATCH") {
        Some(PatchFormat::Ips)
    } else if magic.starts_with(b"UPS") {
        Some(PatchFormat::Ups)
    } else {
        None
    }
}

/// Resolve which format a job should run, given an optional `--format` override.
///
/// The Phase 4d rule in one place, used by `apply_inner` and by batch's `run_job`:
/// magic is **always** read; a forced format wins when the magic is silent, and is
/// refused when the magic contradicts it. See [`ApplyOptions::force_format`].
pub fn resolve_format(
    patch: &Path,
    forced: Option<PatchFormat>,
) -> Result<PatchFormat, RomPatchError> {
    let magic = read_magic(patch)?;
    let detected = classify_magic(&magic);
    match (forced, detected) {
        (None, None) => Err(RomPatchError::UnsupportedFormat),
        (None, Some(f)) => Ok(f),
        (Some(f), None) => Ok(f),
        (Some(f), Some(m)) if f == m => Ok(f),
        (Some(f), Some(m)) => Err(RomPatchError::FormatMismatch {
            forced: f.name(),
            detected: m.name(),
            magic: hex_bytes(&magic),
        }),
    }
}

/// `BPS1` → `"42 50 53 31"`. For logs: the space-separated hex form of a byte run.
pub fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{b:02X}"));
    }
    s
}

/// Name the format of a patch file from its magic bytes.
///
/// [`UnsupportedFormat`](RomPatchError::UnsupportedFormat) when the magic identifies
/// nothing — that is the detection gate `--format` exists to lift (see
/// [`resolve_format`]), and the only gate it lifts.
pub fn detect_format(patch: &Path) -> Result<PatchFormat, RomPatchError> {
    classify_magic(&read_magic(patch)?).ok_or(RomPatchError::UnsupportedFormat)
}

/// Apply a patch to a source ROM, writing the result to `out`.
///
/// Uses default options (verification enabled, idempotent skip enabled).
/// Returns an [`ApplyReport`] with the format, output size, elapsed time,
/// and verification status.
pub fn apply(source: &Path, patch: &Path, out: &Path) -> Result<ApplyReport, RomPatchError> {
    apply_with_options(source, patch, out, &ApplyOptions::default())
}

/// Apply a patch to a source ROM with explicit options.
///
/// Supports BPS, IPS, and xdelta3. For xdelta3, verification and
/// idempotent skip are controlled by the `opts` parameter.
pub fn apply_with_options(
    source: &Path,
    patch: &Path,
    out: &Path,
    opts: &ApplyOptions,
) -> Result<ApplyReport, RomPatchError> {
    apply_inner(source, patch, out, opts, None)
}

/// Replay an in-place rollback journal left behind by an interrupted apply.
///
/// rxdelta writes `<source>.xdelta-journal.tmp` before it touches a file it is
/// rewriting in place, and deletes it once the rewrite is complete. If the run
/// dies mid-write the source is left **torn** and the journal is the only copy
/// of the bytes that were overwritten, so this is what makes a collection
/// recoverable without a backup: `rompatch recover game.rom`.
///
/// Returns `Ok(true)` when a journal was found and replayed, `Ok(false)` when
/// there was nothing to recover. rompatch also calls this automatically before
/// any apply (see [`apply_with_options`]), so a torn source is never handed to a
/// patcher; this entry point exists for the case where you want to heal a file
/// without patching it.
pub fn recover_in_place(source: &Path) -> Result<bool, RomPatchError> {
    heal_journal(source)
}

/// True when `a` and `b` denote the **same underlying file**.
///
/// Public because the CLI needs it to tell "`-o` points at the source" (legal,
/// means in-place) from "`-o` points somewhere else while `--in-place` was also
/// requested" (a contradiction worth refusing). It compares (device, inode) on
/// Unix, so hard links and `./game.rom` vs `game.rom` are caught too — a plain
/// string comparison catches neither.
pub fn is_same_file(a: &Path, b: &Path) -> bool {
    output::same_file(a, b)
}

/// Heal a pending journal *if there is one*. Returns whether anything was
/// replayed.
///
/// WHY unconditionally (not only for `--in-place` jobs): a leftover journal is a
/// statement about the source file — "this file is half-rewritten". That is true
/// whichever patch we are about to run on it, and IPS/BPS would happily patch a
/// torn ROM. Fixing it first costs one sequential read, and only when a journal
/// actually exists.
fn heal_journal(source: &Path) -> Result<bool, RomPatchError> {
    if !output::has_pending_journal(source) {
        return Ok(false);
    }
    let journal = output::journal_path_for(source);
    // The journal can only restore bytes into a file that still exists; if the
    // source is gone, say so plainly instead of reporting a bare NotFound.
    if !source.exists() {
        return Err(RomPatchError::JournalOrphaned {
            journal: journal.display().to_string(),
        });
    }
    match rxdelta::recover_in_place_journal(source) {
        Ok(true) => Ok(true),
        Ok(false) => Ok(false),
        // `InPlaceRollback` keeps the journal on disk so the user can retry; we
        // must not delete it here.
        Err(e) => Err(RomPatchError::Xdelta(xdelta::XdeltaError::from(e))),
    }
}

/// Publish a RAM-built output (BPS/IPS) and apply the manifest's hashes to it.
///
/// WHY this exists: `--expect-before/--expect-after` were xdelta3-only for all of
/// v0.1, because that is the path with a built-in SHA-256 API. A manifest line
/// for a `.bps` job therefore promised verification and silently delivered none
/// — the most dangerous kind of no-op for a collection tool. Here the hashes are
/// honoured for every format, in the order that matters:
///
///   1. source hash **before** anything is written (the only check that can stop
///      a wrong patch); 2. patch applied in RAM; 3. **candidate bytes** hashed
///      before publishing (a wrong target never reaches the disk); 4. publish;
///      5. hash the **published file** — the answer a 0.1.0 bug taught us to
///      check (a skip once published a 0-byte file whose digest was the empty
///      string while the report claimed success).
///
/// `idempotent_skip` deliberately does NOT fire for BPS/IPS: rxdelta's skip is a
/// cheap hash comparison inside the decoder, and emulating it for the RAM formats
/// would mean building the whole output in RAM and comparing it — the same work
/// as applying the patch, and in-place it would rewrite a file for no gain. So
/// for those formats a manifest hash means "verify", not "skip". The CLI table
/// says `applied`, which is the truth.
struct RamPublish {
    size: u64,
    source_verified: bool,
}

fn verify_ram_output(
    source: &Path,
    out: &Path,
    bytes: &[u8],
    in_place: bool,
    opts: &ApplyOptions,
    // "Did the format itself verify the source?" True for BPS (embedded source CRC,
    // checked in `apply_bps`), false for IPS (no checksum exists). Kept as a
    // parameter so 4b's hash logic cannot quietly downgrade what v0.1 already did:
    // a BPS roundtrip used to report `source_verified: true`, and it must go on
    // doing so with no manifest in sight.
    format_verified_source: bool,
) -> Result<RamPublish, RomPatchError> {
    // `verify: false` (--no-verify) must be a real switch: no hashing at all.
    if !opts.verify {
        let published = if in_place {
            output::write_atomic_in_place(out, bytes)?
        } else {
            output::write_atomic(out, bytes)?
        };
        // BPS's CRC check already happened inside apply_bps, so --no-verify means
        // "skip the SHA-256 work", not "claim the source was never checked".
        return Ok(RamPublish {
            size: published,
            source_verified: format_verified_source,
        });
    }

    let mut source_verified = false;
    if let Some(expected) = opts.expect_after.as_deref() {
        // Checked up front, so `--in-place` never touches a file whose hash is
        // already known to be wrong. The expected *output* hash is the best
        // stand-in for a source hash when no `--expect-before` was given: the
        // source of a not-yet-patched job must not already equal the target.
        let actual = xdelta::hash_file(source).map_err(RomPatchError::Xdelta)?;
        if actual == expected {
            return Err(RomPatchError::HashMismatch {
                phase: "source",
                expected: expected.to_string(),
                actual,
            });
        }
    }
    if let Some(expected) = opts.expect_before.as_deref() {
        let actual = xdelta::hash_file(source).map_err(RomPatchError::Xdelta)?;
        if actual != expected {
            return Err(RomPatchError::HashMismatch {
                phase: "source",
                expected: expected.to_string(),
                actual,
            });
        }
        source_verified = true;
    }

    // Candidate bytes hashed *before* publishing, so a decodable-but-wrong patch
    // never lands on disk. Cheap relative to patching, and it is the check that
    // makes `--expect-after` meaningful for BPS/IPS.
    if let Some(expected) = opts.expect_after.as_deref() {
        let mut hasher = rxdelta::Sha256::new();
        use rxdelta::checksum::Checksum;
        hasher.update(bytes);
        let actual = rxdelta::encode_hex(&hasher.digest());
        if actual != expected {
            return Err(RomPatchError::HashMismatch {
                phase: "output",
                expected: expected.to_string(),
                actual,
            });
        }
    }

    let published = if in_place {
        output::write_atomic_in_place(out, bytes)?
    } else {
        output::write_atomic(out, bytes)?
    };

    // Ground-truth check of what the rename actually installed.
    if let Some(expected) = opts.expect_after.as_deref() {
        let actual = xdelta::hash_file(out).map_err(RomPatchError::Xdelta)?;
        if actual != expected {
            return Err(RomPatchError::HashMismatch {
                phase: "output",
                expected: expected.to_string(),
                actual,
            });
        }
    }

    Ok(RamPublish {
        size: published,
        source_verified: source_verified || format_verified_source,
    })
}

/// Internal apply that optionally drives a caller-supplied progress bar.
///
/// Archive layer: when the source or patch is a `.zip`, or the output asks for
/// one, the entries are extracted to temp files next to the output and the
/// unchanged plain pipeline ([`apply_plain`]) runs on those; a `.zip` output is
/// then built from the patched ROM. Without archives this is a straight call to
/// [`apply_plain`]. Batch calls this too, so it gets ZIP support for free.
pub(crate) fn apply_inner(
    source: &Path,
    patch: &Path,
    out: &Path,
    opts: &ApplyOptions,
    progress: Option<&indicatif::ProgressBar>,
) -> Result<ApplyReport, RomPatchError> {
    let source_zip = archive::is_zip(source);
    let patch_zip = archive::is_zip(patch);
    let out_zip = archive::is_zip_path(out);
    if !source_zip && !patch_zip && !out_zip {
        return apply_plain(source, patch, out, opts, progress);
    }

    // Refusals first, in the same inert order as the plain path: nothing is
    // extracted, written or healed before these pass.
    if output::same_file(source, out) {
        if !opts.in_place {
            return Err(RomPatchError::SourceIsOutput {
                path: source.display().to_string(),
            });
        }
        return Err(RomPatchError::Archive {
            path: source.display().to_string(),
            reason: "can't patch inside an archive in place; write a new output instead".into(),
        });
    }
    let format = resolve_format(patch, opts.force_format)?;
    if !opts.allow_overwrite && out.exists() {
        return Err(RomPatchError::ExistingOutput {
            path: out.display().to_string(),
        });
    }

    let work_dir = archive::work_dir_for(out);
    let extracted_source = if source_zip {
        Some(archive::extract_to_temp(source, archive::EntryRole::Rom, &work_dir)?)
    } else {
        None
    };
    let extracted_patch = if patch_zip {
        Some(archive::extract_to_temp(patch, archive::EntryRole::Patch, &work_dir)?)
    } else {
        None
    };
    let source_path = extracted_source.as_ref().map_or(source, |(t, _)| t.path());
    let patch_path = extracted_patch.as_ref().map_or(patch, |(t, _)| t.path());

    // A zip output is built from a plain temp output.
    let staged_out = out_zip.then(|| archive::TempFile::new_in(&work_dir, "out"));
    let plain_out = staged_out.as_ref().map_or(out, |t| t.path());

    // The magic was already checked against the real patch; pin the result so
    // the temp copy is not re-judged (same bytes, same answer, one less read).
    let inner_opts = ApplyOptions {
        force_format: Some(format),
        ..opts.clone()
    };
    let mut report = apply_plain(source_path, patch_path, plain_out, &inner_opts, progress)?;
    report.format_forced = opts.force_format.is_some();
    report.source_entry = extracted_source.as_ref().map(|(_, e)| e.name.clone());
    report.patch_entry = extracted_patch.as_ref().map(|(_, e)| e.name.clone());

    if let Some(staged) = &staged_out {
        // A skip (xdelta3 idempotent) wrote nothing: there is nothing to zip,
        // and publishing an empty archive would be the 0.1.0 bug in a new coat.
        if !report.skipped {
            let rom_name = match &extracted_source {
                Some((_, e)) => e.name.clone(),
                None => source.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            };
            let entry_name = archive::output_entry_name(out, &rom_name);
            report.archive_size = Some(archive::zip_single_file(staged.path(), &entry_name, out)?);
            report.output_zipped = true;
        }
    }
    Ok(report)
}

/// The plain-file pipeline: no archives, every path is a real file.
///
/// The bar is only ever *used*; ownership stays with the caller (batch mode
/// creates every bar up front so rows can be pinned in input order — see
/// `batch.rs`). When `progress` is `None`, the xdelta3 path draws its own bar
/// to stderr, which is the single-file behaviour from Phase 3.
fn apply_plain(
    source: &Path,
    patch: &Path,
    out: &Path,
    opts: &ApplyOptions,
    progress: Option<&indicatif::ProgressBar>,
) -> Result<ApplyReport, RomPatchError> {
    // Guard first: never truncate a file we are about to read. Patching onto the
    // source is legal only when the caller opted into `--in-place`, which is what
    // selects a crash-safe rewrite path (journal for xdelta3, staged rename for
    // the RAM-built formats).
    let in_place = output::same_file(source, out);
    if in_place && !opts.in_place {
        return Err(RomPatchError::SourceIsOutput {
            path: source.display().to_string(),
        });
    }

    // Format next, before the journal is healed. WHY this order matters for 4d:
    // reading magic bytes needs no writes, so a `--format` disagreement is detected
    // while the job is still inert — a refusal never heals a journal as a side
    // effect, never publishes anything, and leaves the source exactly as it was.
    // The 4a journal policy (heal before ANY patcher reads the source) is unchanged.
    let format = resolve_format(patch, opts.force_format)?;
    let format_forced = opts.force_format.is_some();

    // Collision guard (2026-12-03 audit): a successful apply used to silently
    // replace a pre-existing output; refuse instead unless the caller opted
    // in. Same placement rule as the --format refusal above: before the journal
    // is healed and before any patcher opens a file, so a refusal is inert —
    // no bytes written, no journal touched, filesystem exactly as found.
    // `--in-place` is exempt: there the output *is* the source.
    if !in_place && !opts.allow_overwrite && out.exists() {
        return Err(RomPatchError::ExistingOutput {
            path: out.display().to_string(),
        });
    }

    // Heal an interrupted in-place write before any patcher reads the source.
    let journal_recovered = heal_journal(source)?;

    let start = Instant::now();
    let mut xdelta_windows = None;
    let mut xdelta_written = None;

    let (output_size, source_verified, skipped) = match format {
        PatchFormat::Bps => {
            let bytes = bps::apply_bps(source, patch)?;
            // BPS carries its own source CRC in the footer, and `apply_bps` checks
            // it, so the source IS verified here no matter what the manifest says.
            let verified = verify_ram_output(source, out, &bytes, in_place, opts, true)?;
            (verified.size, verified.source_verified, false)
        }
        PatchFormat::Ips => {
            let bytes = ips::apply_ips(source, patch)?;
            // IPS has no checksum in the format at all, so without a manifest hash
            // there is genuinely nothing that verified this source.
            let verified = verify_ram_output(source, out, &bytes, in_place, opts, false)?;
            (verified.size, verified.source_verified, false)
        }
        PatchFormat::Xdelta3 => {
            let xdelta_opts = xdelta::XdeltaOptions {
                verify_source: opts.verify,
                verify_output: opts.verify,
                idempotent_skip: opts.idempotent_skip,
                expect_before: opts
                    .expect_before
                    .as_deref()
                    .map(xdelta::parse_hex)
                    .transpose()
                    .map_err(RomPatchError::Xdelta)?,
                expect_after: opts
                    .expect_after
                    .as_deref()
                    .map(xdelta::parse_hex)
                    .transpose()
                    .map_err(RomPatchError::Xdelta)?,
                progress: progress.cloned(),
                in_place,
            };
            let report = xdelta::apply_xdelta3(source, patch, out, &xdelta_opts)?;
            // `-vv` facts, kept per-format (see ApplyReport).
            xdelta_windows = Some(report.windows);
            xdelta_written = Some(report.written_bytes);
            (report.output_size, opts.verify, !report.applied)
        }
        // Reachable only via `force_format`: detection already refuses these, so the
        // magic can never route here. The message must name the format the user
        // asked for; the CLI composes it (4d wording: "accepted tokens that
        // fail at apply-time as UnsupportedFormat").
        PatchFormat::Pps | PatchFormat::Ups | PatchFormat::Unknown => {
            return Err(RomPatchError::UnsupportedFormat)
        }
    };

    let elapsed_ms = start.elapsed().as_millis() as u64;

    Ok(ApplyReport {
        format,
        output_size,
        elapsed_ms,
        source_verified,
        skipped,
        in_place,
        journal_recovered,
        format_forced,
        xdelta_windows,
        xdelta_written_bytes: xdelta_written,
        source_entry: None,
        patch_entry: None,
        output_zipped: false,
        archive_size: None,
    })
}

// ---------------------------------------------------------------------------
// Patch creation (internal + test support)
// ---------------------------------------------------------------------------
//
// The CLI no longer exposes create subcommands (removed in the 2026-12-01 audit),
// but the library keeps these functions because:
//   * integration tests use them to generate patches (format_test, verbose_test);
//   * the future GUI will need them (DESIGN.md §6);
//   * they are 100% tested and working.
//
// If you are reading this and wondering "why is create here if the CLI doesn't
// have create?" — that's the question I'd ask too. Answer: the library is the
// engine, the CLI is a thin shell. The engine can make patches; the CLI just
// doesn't advertise it right now.

/// Report returned by the create functions.
#[derive(Debug)]
pub struct CreateReport {
    pub source_size: u64,
    pub target_size: u64,
    pub patch_size: u64,
}

/// Create an IPS patch that transforms `source` into `target`.
///
/// Uses `flips::IpsBuilder` under the hood. Returns the patch bytes.
pub fn create_ips(source: &[u8], target: &[u8]) -> Result<Vec<u8>, RomPatchError> {
    let mut builder = flips::IpsBuilder::new();
    builder.source(source).target(target);
    let patch = builder.build()?;

    Ok(patch.as_ref().to_vec())
}

/// Create an IPS patch file from source and target ROM files.
pub fn create_ips_file(source: &Path, target: &Path, out: &Path) -> Result<CreateReport, RomPatchError> {
    let source_bytes = std::fs::read(source)?;
    let target_bytes = std::fs::read(target)?;

    let patch_bytes = create_ips(&source_bytes, &target_bytes)?;
    output::write_atomic(out, &patch_bytes)?;

    Ok(CreateReport {
        source_size: source_bytes.len() as u64,
        target_size: target_bytes.len() as u64,
        patch_size: patch_bytes.len() as u64,
    })
}

/// Create a patch of a chosen format that transforms `source` into `target`.
///
/// Single entry point that routes to the per-format creator. The CLI used to have
/// `create-bps` / `create-ips` / `create-xd3` subcommands; those are gone, but this
/// function stays for tests and the future GUI.
pub fn create(
    source: &Path,
    target: &Path,
    out: &Path,
    format: PatchFormat,
) -> Result<CreateReport, RomPatchError> {
    // Zipped original/modified ROMs are extracted next to the output first; the
    // temp files are removed when this function returns, whatever happens.
    let work_dir = archive::work_dir_for(out);
    let source_tmp = if archive::is_zip(source) {
        Some(archive::extract_to_temp(source, archive::EntryRole::Rom, &work_dir)?.0)
    } else {
        None
    };
    let target_tmp = if archive::is_zip(target) {
        Some(archive::extract_to_temp(target, archive::EntryRole::Rom, &work_dir)?.0)
    } else {
        None
    };
    let source = source_tmp.as_ref().map_or(source, |t| t.path());
    let target = target_tmp.as_ref().map_or(target, |t| t.path());
    match format {
        PatchFormat::Bps => bps::create_bps(source, target, out).map(|r| CreateReport {
            source_size: r.source_size,
            target_size: r.target_size,
            patch_size: r.patch_size,
        }),
        PatchFormat::Ips => create_ips_file(source, target, out),
        PatchFormat::Xdelta3 => xdelta_create::create_xd3_file(
            source,
            target,
            out,
            &xdelta_create::XdeltaCreateOptions::default(),
        ),
        PatchFormat::Pps | PatchFormat::Ups | PatchFormat::Unknown => {
            Err(RomPatchError::UnsupportedFormat)
        }
    }
}

