//! Safe output file writing.
//!
//! WHY this module exists (Phase 3 hardening, found by probing the real binary):
//!
//! `apply_xdelta3()` used to call `File::create(out)` *before* handing the output
//! to rxdelta. Two bugs fell out of that single line:
//!
//! 1. **Idempotent skip produced a 0-byte ROM.** When rxdelta detected that the
//!    source already matched the target, it wrote nothing — but the file had
//!    already been created and truncated. The tool exited 0 with a green check
//!    mark and a 100 % progress bar next to an empty file (SHA-256
//!    `e3b0c4...b855`, the digest of nothing).
//!
//! 2. **A failed apply left a half-written ROM on disk.** A partial file with a
//!    plausible name (e.g. `game.patched.rom`) is the most dangerous artifact in
//!    a ROM collection: it looks like a successful output until a verification
//!    pass disagrees.
//!
//! The fix is the classic publish-then-rename pattern (the same approach rxdelta
//! itself uses for its crash-safe in-place path):
//!
//!   * nothing is created until the first byte is actually written (`Write` impl
//!     creates the temp file lazily),
//!   * bytes go to `<output>.part` in the destination directory,
//!   * success = flush + sync + atomic `rename()` onto the final name,
//!   * failure/skip = `rollback()` deletes the temp file and leaves the
//!     destination directory exactly as it was found.
//!
//! A side benefit: if `<output>` already held a good ROM and this run fails, the
//! existing file is left untouched instead of truncated.
//!
//! ## Phase 4a: in-place output (`--in-place`)
//!
//! There are two *different* ways to patch a file onto itself, and they are not
//! interchangeable:
//!
//! 1. **Staged rename** (`TempOutput::in_place`, used for BPS/IPS, which build
//!    the output in RAM): write `<source>.part`, fsync, `rename()` over the
//!    source. Crash-safe — the old file is intact until the rename — but it
//!    **replaces the inode**, so other hard links (and reflink/dedup copies)
//!    keep pointing at the *unpatched* content. The source's permission bits are
//!    copied onto the temp file, otherwise a ROM would silently come back with
//!    the process umask instead of the mode it had.
//! 2. **rxdelta's journalled write-back** (xdelta3): the file is resized and
//!    rewritten **in place**, so the inode survives and every hard link sees the
//!    patched bytes. Rollback comes from `<source>.xdelta-journal.tmp`.
//!
//! Both names live here so there is exactly one definition of each.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Temp path used while a job is in flight: `<out>.part` in the same directory.
///
/// Keeping the temp file next to the destination guarantees the final `rename()`
/// stays on one filesystem (a cross-device rename would fail).
pub(crate) fn temp_path_for(out: &Path) -> PathBuf {
    let name = out
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rompatch-output".to_string());
    out.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .join(format!("{name}.part"))
}

/// The rollback journal rxdelta writes next to a source it is about to rewrite
/// in place (`<source>.xdelta-journal.tmp`).
///
/// WHY rompatch needs this name at all: rxdelta replays a stale journal by
/// itself, but *we* replay it first so (a) a torn source is never handed to any
/// patcher — BPS/IPS included — and (b) the user is actually told that an
/// interrupted run was healed. See DESIGN.md §Open Question 4.
pub(crate) fn journal_path_for(source: &Path) -> PathBuf {
    // Reuse rxdelta's own suffix so our idea of "the journal" can never drift
    // from the file it actually creates.
    let mut s = source.as_os_str().to_os_string();
    s.push(rxdelta::IN_PLACE_JOURNAL_SUFFIX);
    PathBuf::from(s)
}

/// True when `source` has a pending in-place journal, i.e. a previous run died
/// while rewriting it and its content is currently torn.
pub(crate) fn has_pending_journal(source: &Path) -> bool {
    journal_path_for(source).exists()
}

/// A lazily-created output file that is only published on success.
///
/// Nothing touches the filesystem until `write()` is called for the first time.
/// Call [`TempOutput::finish`] to publish, or [`TempOutput::rollback`] to discard.
pub(crate) struct TempOutput {
    /// Where the bytes land while the job is running.
    temp: PathBuf,
    /// Final destination, used only by `finish()`.
    target: PathBuf,
    /// Open handle, or None if we have not written a single byte yet.
    file: Option<File>,
    /// Bytes actually written through this handle (for reporting).
    written: u64,
    /// If set, the temp file inherits this file's permission bits when it is
    /// created. Only the in-place variant uses it (see module docs).
    inherit_mode_from: Option<PathBuf>,
}

impl TempOutput {
    pub(crate) fn new(target: &Path) -> Self {
        Self::with_mode(target, None)
    }

    /// Staged output that will be renamed *onto* `target`, keeping the mode
    /// `target` already has. Used by `--in-place` for the RAM-built formats.
    pub(crate) fn in_place(target: &Path) -> Self {
        Self::with_mode(target, Some(target.to_path_buf()))
    }

    fn with_mode(target: &Path, inherit_mode_from: Option<PathBuf>) -> Self {
        TempOutput {
            temp: temp_path_for(target),
            target: target.to_path_buf(),
            file: None,
            written: 0,
            inherit_mode_from,
        }
    }

    /// Open the temp file on first use.
    fn ensure(&mut self) -> std::io::Result<&mut File> {
        if self.file.is_none() {
            // Resolve the mode to inherit *before* touching `self.file`, so the
            // borrow of `inherit_mode_from` is over before we mutate the struct.
            let inherited = self
                .inherit_mode_from
                .as_ref()
                .and_then(|src| fs::metadata(src).ok())
                .map(|meta| meta.permissions());

            let file = File::create(&self.temp)?;
            if let Some(perms) = inherited {
                // Best effort: a filesystem that will not carry the mode over
                // (9p/WSL mounts) must not fail the patch. The bytes are what
                // matter; the mode is cosmetic here.
                let _ = fs::set_permissions(&self.temp, perms);
            }
            self.file = Some(file);
        }
        Ok(self.file.as_mut().expect("file was just opened"))
    }

    /// Create the (still empty) temp file on purpose.
    ///
    /// Used by [`write_atomic`] so that a legitimately empty output is still
    /// published as an empty file, rather than silently producing nothing.
    pub(crate) fn create_explicit(&mut self) -> std::io::Result<()> {
        self.ensure()?;
        Ok(())
    }

    /// Publish the temp file as the final output, returning the size that was
    /// actually published (0 when nothing was written).
    ///
    /// If nothing was written this is a no-op: a skipped job must NOT leave a
    /// 0-byte file behind (that was bug #1 above).
    pub(crate) fn finish(&mut self) -> std::io::Result<u64> {
        let Some(file) = self.file.take() else {
            return Ok(0); // nothing written → no output file, by design
        };
        drop(file); // close before renaming

        // Sync before rename so a power loss can never publish a truncated ROM
        // under the final, trustworthy-looking name. The rename itself is atomic.
        let published = publish(&self.temp, &self.target)?;
        self.written = published;
        Ok(published)
    }

    /// Discard the temp file. Called when a job fails part-way through.
    pub(crate) fn rollback(&mut self) {
        if self.file.take().is_some() || self.temp.exists() {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

impl Write for TempOutput {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.ensure()?.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        let n = self.ensure()?.write_vectored(bufs)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

/// sync + rename a temp file onto its final name, returning the file size.
fn publish(temp: &Path, target: &Path) -> std::io::Result<u64> {
    // Re-open to fsync the *contents* we just wrote (the handle in TempOutput was
    // already flushed when we dropped it).
    if let Ok(f) = File::open(temp) {
        // Best-effort: some filesystems (9p/WSL mounts) may reject fsync; the
        // rename is still atomic, so a failure here is not fatal.
        let _ = f.sync_all();
    }

    // std::fs::rename replaces an existing target and is atomic: rename(2) on
    // Unix, MoveFileEx(MOVEFILE_REPLACE_EXISTING) on Windows. So the final name
    // either still holds the old file or the new one — never a half-written mix.
    fs::rename(temp, target)?;

    fs::metadata(target).map(|m| m.len()).map_err(|e| {
        // Should not happen, but if we cannot even stat what we just published,
        // surface it as an I/O error rather than panicking.
        std::io::Error::new(e.kind(), format!("could not stat published output: {e}"))
    })
}

/// One-shot atomic write for the formats that build the whole output in RAM
/// (BPS/IPS via Flips). Same publish semantics as [`TempOutput`].
///
/// Returns the size actually published, which is what callers report.
pub(crate) fn write_atomic(out: &Path, bytes: &[u8]) -> std::io::Result<u64> {
    publish_bytes(TempOutput::new(out), bytes)
}

/// [`write_atomic`] for `--in-place`: the same staged write, but the temp file
/// inherits the source's mode before being renamed over it.
pub(crate) fn write_atomic_in_place(out: &Path, bytes: &[u8]) -> std::io::Result<u64> {
    publish_bytes(TempOutput::in_place(out), bytes)
}

fn publish_bytes(mut tmp: TempOutput, bytes: &[u8]) -> std::io::Result<u64> {
    if bytes.is_empty() {
        // A zero-byte output is unusual but legitimate; make it explicit rather
        // than letting the lazy rule silently swallow the file.
        tmp.create_explicit()?;
    } else {
        tmp.write_all(bytes)?;
    }
    match tmp.finish() {
        Ok(size) => Ok(size),
        Err(e) => {
            tmp.rollback();
            Err(e)
        }
    }
}

/// True when `a` and `b` denote the *same underlying file*.
///
/// WHY this matters: `apply()` opens the output before patching. If the caller
/// writes the output onto the source (`rompatch apply game.rom patch.xd3 -o
/// game.rom`), the input gets truncated out from under the patcher — which for
/// the streaming xdelta3 path meant a 16 KiB source ROM became 0 bytes, with an
/// error message blaming the patch file instead of us.
///
/// On Unix we compare (device, inode) so **hard links** are caught too, not just
/// identical path strings. When either side does not exist yet we fall back to a
/// normalized path comparison (`./game.rom` vs `game.rom` must match).
pub(crate) fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) {
            return ma.dev() == mb.dev() && ma.ino() == mb.ino();
        }
    }

    let norm = |p: &Path| -> PathBuf {
        // canonicalize() needs the path to exist; fall back to an absolute,
        // lexically normalized path for outputs that have not been created yet.
        fs::canonicalize(p).unwrap_or_else(|_| {
            std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
        })
    };
    norm(a) == norm(b)
}
