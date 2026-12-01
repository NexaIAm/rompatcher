//! xdelta3 (VCDIFF) patch **creation** — Phase 4c.
//!
//! Kept for the `create()` dispatcher and integration tests. The CLI no longer
//! exposes a `create-xd3` subcommand (removed in the 2026-12-01 audit), but the
//! library keeps this module because:
//!   * `format_test.rs` and `verbose_test.rs` use `create()` to generate `.xd3` patches;
//!   * the future GUI will need patch creation (DESIGN.md §6);
//!   * it is 100% tested and working.
//!
//! The encoder is the vendored xdelta3 3.2.2 C library in `xdelta3-sys`, compiled
//! with `SECONDARY_LZMA=1`. Its output is proven to round-trip through our decoder
//! (rxdelta) by the tests in `xdelta3-sys/tests/`.

use std::path::Path;

use crate::output;
use crate::xdelta::XdeltaError;
use crate::{CreateReport, RomPatchError};

/// Options for [`create_xdelta3`].
#[derive(Debug, Clone)]
pub struct XdeltaCreateOptions {
    /// Compression level, xdelta3's own scale: 0..=9 (0 = no string matching).
    /// Default 6 = xdelta3's CLI default.
    pub level: u32,
    /// Decode the created patch with rxdelta and compare it with the target before
    /// publishing. See module docs.
    pub verify: bool,
}

impl Default for XdeltaCreateOptions {
    fn default() -> Self {
        XdeltaCreateOptions {
            level: 6,
            verify: true,
        }
    }
}

/// Map the low-level encoder error into a rompatch error.
fn encode_error(e: xdelta3_sys::Xd3SysError) -> XdeltaError {
    match e {
        xdelta3_sys::Xd3SysError::InvalidLevel(level) => XdeltaError::Encode(format!(
            "invalid compression level {level} (xdelta3 supports 0..=9, like its -0..-9)"
        )),
        xdelta3_sys::Xd3SysError::OutputBufferTooSmall => XdeltaError::Encode(
            "patch did not fit the encoder's output buffer; the input pair is beyond \
             what the memory encoder can handle"
                .to_string(),
        ),
        xdelta3_sys::Xd3SysError::InputTooLarge { which, len } => XdeltaError::Encode(format!(
            "{which} size {len} bytes exceeds the 64-bit size xdelta3's ABI uses"
        )),
        xdelta3_sys::Xd3SysError::EncodeFailed { code, message } => XdeltaError::Encode(format!(
            "xdelta3 encoder failed (code {code}): {message}"
        )),
    }
}

/// Encode an xdelta3 (VCDIFF) delta from in-memory source/target bytes.
///
/// Returns the patch bytes. `source` may be empty, which produces a
/// compression-only delta (xdelta3's no-`-s` mode).
pub fn create_xdelta3(
    source: &[u8],
    target: &[u8],
    opts: &XdeltaCreateOptions,
) -> Result<Vec<u8>, RomPatchError> {
    let patch = xdelta3_sys::encode(target, source, opts.level).map_err(encode_error)?;

    if opts.verify {
        verify_patch(&patch, source, target)?;
    }

    Ok(patch)
}

/// Prove the patch decodes back to `target` using the decoder we ship.
fn verify_patch(patch: &[u8], source: &[u8], target: &[u8]) -> Result<(), RomPatchError> {
    let mut decoded: Vec<u8> = Vec::new();
    rxdelta::apply(
        patch,
        if source.is_empty() {
            None
        } else {
            Some(source)
        },
        &mut decoded,
        &rxdelta::ApplyOptions::default(),
    )
    .map_err(|e| {
        XdeltaError::Encode(format!(
            "the patch we just created does not decode with rxdelta: {e}"
        ))
    })?;

    if decoded.len() != target.len() {
        return Err(RomPatchError::Xdelta(XdeltaError::Encode(format!(
            "created patch decodes to {} bytes, target is {} bytes",
            decoded.len(),
            target.len()
        ))));
    }

    if let Some(i) = decoded
        .iter()
        .zip(target.iter())
        .position(|(a, b)| a != b)
    {
        let diffs = decoded.iter().zip(target.iter()).filter(|(a, b)| a != b).count();
        return Err(RomPatchError::Xdelta(XdeltaError::Encode(format!(
            "created patch does not reproduce the target: first diff at byte {i} \
             (got {}, want {}), {diffs} byte(s) differ",
            decoded[i], target[i]
        ))));
    }

    Ok(())
}

/// Create an xdelta3 patch file from source and target ROM files.
///
/// Reads both files, encodes, optionally verifies the round-trip, and publishes
/// through the staged output path (`<out>.part` → fsync → atomic rename), so a
/// failed create leaves **no** file at `out`.
pub fn create_xd3_file(
    source: &Path,
    target: &Path,
    out: &Path,
    opts: &XdeltaCreateOptions,
) -> Result<CreateReport, RomPatchError> {
    require_file(source, "source")?;
    require_file(target, "target")?;

    let source_bytes = std::fs::read(source)?;
    let target_bytes = std::fs::read(target)?;

    let patch_bytes = create_xdelta3(&source_bytes, &target_bytes, opts)?;

    let published = output::write_atomic(out, &patch_bytes)?;

    Ok(CreateReport {
        source_size: source_bytes.len() as u64,
        target_size: target_bytes.len() as u64,
        patch_size: published,
    })
}

/// "That path must be an existing file, and the error must say which one."
fn require_file(path: &Path, which: &str) -> Result<(), RomPatchError> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => Ok(()),
        Ok(_) => Err(RomPatchError::Xdelta(XdeltaError::Encode(format!(
            "{which} path {:?} is not a file",
            path
        )))),
        Err(e) => Err(RomPatchError::Xdelta(XdeltaError::Encode(format!(
            "{which} file not found: {path:?} ({e})"
        )))),
    }
}
