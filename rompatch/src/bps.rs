//! BPS (Beat Patch System) support, powered by the Flips C library.

use std::path::Path;
use crate::output;
use crate::RomPatchError;

/// Apply a BPS patch to a source ROM, returning the patched bytes.
///
/// Uses `flips::BpsPatch` under the hood. We verify the source CRC32
/// ourselves (Flips doesn't by default).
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
