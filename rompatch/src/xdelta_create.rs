//! xdelta3 (VCDIFF) patch **creation** — Phase 4c.
//!
//! THE GAP THIS FILLS: apply has always worked via `rxdelta`, but rxdelta is
//! decode-only, so until now rompatch could not produce an .xd3 at all (DESIGN §9 Q3,
//! §7 Phase 4c). Creating one needs a VCDIFF *encoder*, and the 4c research settled
//! that only the LZMA secondary codec is relevant to us: rxdelta decodes nothing else
//! (`decoder/mod.rs`: "only LZMA secondary compression is supported"), and the scene's
//! .xd3 files use LZMA since xdelta3 3.0. So the encoder is the vendored xdelta3
//! 3.2.2 C library in `xdelta3-sys`, compiled with `SECONDARY_LZMA=1`, and its output
//! is proven to round-trip through **our** decoder by
//! `rompatch/xdelta3-sys/tests/encode_decode_roundtrip.rs`.
//!
//! WHAT WE DELIBERATELY DO NOT REPRODUCE: xdelta3's CLI writes an **application
//! header** (`hdr_ind = 0x05`, payload `<target-file>#<sha1-of-target>`) that the
//! memory-level encoder we call does not emit (`hdr_ind = 0x01`, secondary id only).
//! Measured: for the same fixture, the CLI's `-9` patch is 216 bytes and ours is 71,
//! and each decodes the other bit-exactly. The appheader is a provenance note about
//! *the CLI's input file names*; a library create() has no meaningful target file
//! name to advertise (the caller decides where the target lives), so we do not fabricate
//! one. rxdelta parses and skips it happily, so this affects nothing about compatibility.
//!
//! VERIFICATION BY DEFAULT: `create_xdelta3` decodes the patch it just made with
//! rxdelta and compares it against the target before publishing. WHY: the alternative
//! is shipping a patch that only fails at apply time, in someone's ROM collection,
//! months later. The cost is one decode (measured: 12 MiB in ~0.3 s) and one extra
//! copy of the target in RAM — both bounded by the same RAM model `create_bps` and
//! `create_ips_file` already use. Pass `verify: false` for the fast path.
//!
//! RAM MODEL, stated plainly: source, target, patch, and (when verifying) the decoded
//! target are all in memory. Same limit as BPS/IPS creation today; huge ISOs need a
//! streaming create, which is a separate design decision, not an oversight here.

use std::path::Path;

use crate::output;
use crate::xdelta::XdeltaError;
use crate::{CreateReport, RomPatchError};

/// Options for [`create_xdelta3`].
#[derive(Debug, Clone)]
pub struct XdeltaCreateOptions {
    /// Compression level, xdelta3's own scale: 0..=9 (0 = no string matching, i.e.
    /// xdelta3's `-0`). Default 6 = xdelta3's CLI default.
    ///
    /// WHAT THE LEVEL ACTUALLY CONTROLS IN THIS BUILD: the LZMA preset
    /// (`xdelta3-lzma.h` reads it out of the flags). The string matcher stays at
    /// xdelta3's built-in default profile — the one its `-6` uses — because
    /// `xd3_encode_memory` does not expose `xd3_config::smatch_cfg`, and the CLI's
    /// `-1` FASTEST / `-9` SLOW profiles are a CLI-level mapping. Sizes below are
    /// measured against the CLI, not asserted from theory.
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
///
/// Kept in one place so the CLI sees `Xdelta(...)` strings with the same shape as
/// the apply path's messages (which already carry file context).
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
///
/// Naming follows the two existing creators: `create_ips(source, target) -> Vec<u8>`
/// is the bytes level, `create_ips_file(..)` is the file level. Same pair here.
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
///
/// Comparison is length + first differing byte + a count — the buffers are never
/// printed (DESIGN token rule; a 200 KiB Debug dump once ended a session).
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
/// failed create leaves **no** file at `out` — the same promise the apply path makes
/// about ROMs (DESIGN §"Output safety"). Patch files are as dangerous as ROMs when
/// they look finished and are not.
pub fn create_xd3_file(
    source: &Path,
    target: &Path,
    out: &Path,
    opts: &XdeltaCreateOptions,
) -> Result<CreateReport, RomPatchError> {
    // Preflight both input paths and NAME the missing one. A create job takes TWO
    // paths, and a bare "No such file or directory (os error 2)" in that situation is
    // a riddle about which one — the same reason batch's run_job preflights its two
    // paths (DESIGN 4b).
    require_file(source, "source")?;
    require_file(target, "target")?;

    let source_bytes = std::fs::read(source)?;
    let target_bytes = std::fs::read(target)?;

    let patch_bytes = create_xdelta3(&source_bytes, &target_bytes, opts)?;

    // `write_atomic` publishes bytes only; a failure above means we never get here,
    // so nothing is left behind.
    let published = output::write_atomic(out, &patch_bytes)?;

    Ok(CreateReport {
        source_size: source_bytes.len() as u64,
        target_size: target_bytes.len() as u64,
        // Report what the rename actually installed, not what encode returned.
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
