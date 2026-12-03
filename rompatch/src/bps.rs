//! BPS (Beat Patch System) support, powered by the Flips C library.

use std::path::Path;
use crate::output;
use crate::RomPatchError;

/// Apply a BPS patch to a source ROM, returning the patched bytes.
///
/// Uses `flips::BpsPatch` under the hood. We verify the source CRC32
/// ourselves (Flips doesn't by default).
///
/// NOTE on "Apply Anyway" (2026-12-03 research): there is deliberately NO
/// option to waive this check, because it would not help. Even a caller that
/// rewrites the patch footer to match a wrong source (see
/// `test_bps_decoder_floor_refuses_a_forged_footer`) still gets
/// `Flips(NotThis)`: the flips C core validates the **output** CRC after
/// decoding, and the safe Rust wrapper hardcodes `accept_wrong_input = false`.
/// A waiver flag would only downgrade the error message, so it does not exist.
pub fn apply_bps(source: &Path, patch: &Path) -> Result<Vec<u8>, RomPatchError> {
    let patch_bytes = std::fs::read(patch)?;
    let source_bytes = std::fs::read(source)?;

    // Verify source CRC32 (stored in the last 12 bytes of the patch)
    if patch_bytes.len() >= 12 {
        let stored_crc = u32::from_le_bytes(
            patch_bytes[patch_bytes.len() - 12..patch_bytes.len() - 8].try_into().unwrap(),
        );
        let computed_crc = crc32fast::hash(&source_bytes);
        if stored_crc != computed_crc {
            return Err(RomPatchError::SourceCrcMismatch {
                expected: stored_crc,
                computed: computed_crc,
            });
        }
    }

    let patch = flips::BpsPatch::new(&patch_bytes);
    let output = patch.apply(&source_bytes)?;

    Ok(output.as_ref().to_vec())
}

/// The source CRC32 a BPS patch's footer promises; `Ok(None)` when the file is
/// too short to carry a footer.
///
/// Read-only pre-flight for the GUI's ✅/⚠️ verdict: it reads exactly the bytes
/// [`apply_bps`] checks, so a verdict shown *before* Apply can never disagree
/// with the apply-time decision. Only the 4 footer bytes are read — no need to
/// pull a whole multi-megabyte patch into RAM to know what it expects.
pub fn expected_source_crc(patch: &Path) -> Result<Option<u32>, RomPatchError> {
    use std::io::{Read, Seek, SeekFrom};

    let mut f = std::fs::File::open(patch)?;
    let len = f.metadata()?.len();
    if len < 12 {
        return Ok(None);
    }
    f.seek(SeekFrom::Start(len - 12))?;
    let mut tail = [0u8; 4];
    f.read_exact(&mut tail)?;
    Ok(Some(u32::from_le_bytes(tail)))
}

/// CRC32 of a file, streamed in 1 MiB chunks so large ROMs are not loaded whole.
///
/// This is the same CRC32 that BPS stores as its source/target checksums, so
/// the result can be compared directly against [`expected_source_crc`].
pub fn file_crc32(path: &Path) -> Result<u32, RomPatchError> {
    use std::io::Read;

    let mut f = std::fs::File::open(path)?;
    let mut hasher = crc32fast::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

/// Create a BPS patch from source and target bytes, returning the patch bytes.
///
/// Uses `flips::BpsLinearBuilder` under the hood (linear patch, no delta
/// compression). Kept for tests that need the raw patch bytes.
pub fn create_bps_patch(source: &[u8], target: &[u8]) -> Result<Vec<u8>, RomPatchError> {
    let mut builder = flips::BpsLinearBuilder::new();
    builder.source(source).target(target);
    let patch = builder.build()?;

    Ok(patch.as_ref().to_vec())
}

/// Create a BPS patch file from source and target ROM files.
///
/// Uses `flips::BpsLinearBuilder` under the hood (linear patch, no delta
/// compression). Kept for the `create()` dispatcher and tests.
pub fn create_bps(source: &Path, target: &Path, out: &Path) -> Result<CreateBpsReport, RomPatchError> {
    let source_bytes = std::fs::read(source)?;
    let target_bytes = std::fs::read(target)?;

    let mut builder = flips::BpsLinearBuilder::new();
    builder.source(&source_bytes).target(&target_bytes);
    let patch = builder.build()?;
    output::write_atomic(out, patch.as_ref())?;

    Ok(CreateBpsReport {
        source_size: source_bytes.len() as u64,
        target_size: target_bytes.len() as u64,
        patch_size: patch.as_ref().len() as u64,
    })
}

/// Report returned by [`create_bps`].
#[derive(Debug)]
pub struct CreateBpsReport {
    pub source_size: u64,
    pub target_size: u64,
    pub patch_size: u64,
}
