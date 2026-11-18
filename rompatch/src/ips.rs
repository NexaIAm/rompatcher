//! IPS (Improved Patch System) support, powered by the Flips C library.
//!
//! IPS is a simple binary patch format:
//!   - Magic: `PATCH` (5 bytes)
//!   - Optional header lines starting with `#`
//!   - Body: sequence of `(offset: 3 bytes LE) → (data: N bytes)`
//!   - Offset `0xFFFFFF` signals "delete from here to end"
//!
//! Unlike BPS, IPS has **no CRC**, so we cannot verify the source ROM.
//! We do validate the patch itself using Flips' `IpsStudy` before applying.

use std::path::Path;
use crate::RomPatchError;

/// Apply an IPS patch to a source ROM, returning the patched bytes.
///
/// Uses `flips::IpsPatch` under the hood.
///
/// # Verification
/// IPS patches don't carry a source CRC, so we can't verify the source
/// before applying. We do run `IpsStudy` to validate the patch structure
/// and catch corrupted/malformed patches early.
pub fn apply_ips(source: &Path, patch: &Path) -> Result<Vec<u8>, RomPatchError> {
    let patch_bytes = std::fs::read(patch)?;
    let source_bytes = std::fs::read(source)?;

    // Validate the patch before applying (catches corrupted patches early).
    // `IpsStudy` is a lightweight check — it parses the patch header/body
    // and reports structural errors without doing the actual patching work.
    let study = flips::IpsPatch::new(&patch_bytes).study();
    match study {
        Ok(_) => {
            // Patch is structurally valid — proceed.
            // (We don't use study.apply() because it requires the study
            //  object to stay alive; a plain apply is simpler here.)
        }
        Err(flips::Error::Invalid) => {
            return Err(RomPatchError::InvalidPatch);
        }
        Err(flips::Error::NotThis) => {
            // Patch header says it's for a different ROM.
            return Err(RomPatchError::SourceMismatch);
        }
        Err(e) => {
            // Some other Flips error — wrap it generically.
            return Err(RomPatchError::Flips(e));
        }
    }

    // Now apply the patch.
    let patch = flips::IpsPatch::new(&patch_bytes);
    let output = patch.apply(&source_bytes)?;

    Ok(output.as_ref().to_vec())
}
