//! Safe-ish Rust wrapper over the vendored xdelta3 3.2.2 encoder.
//!
//! WHY HAND-WRITTEN FFI: the crates.io `xdelta3` crate (0.1.5) generates its bindings
//! with bindgen 0.52 (needs libclang — absent on this box) and, more importantly, its
//! build.rs compiles xdelta3 WITHOUT LZMA (`SECONDARY_DJW/FGK=1`, no `SECONDARY_LZMA`)
//! and calls `xd3_encode_memory(..., flags = 0)`, i.e. NO secondary compression at all.
//! DESIGN.md 4c research: rxdelta, our decoder, accepts *only* the LZMA secondary, and
//! the scene's .xd3 files are LZMA. So we vendor xdelta3 3.2.2's C, compile it
//! ourselves with SECONDARY_LZMA=1, and declare the two FFI functions by hand. The ABI
//! is two integers per pointer — the whole surface (see xdelta3.h:1149).
//!
//! THE ABI, and the proof behind it:
//!   int xd3_encode_memory(const uint8_t *input, usize_t input_size,
//!                         const uint8_t *source, usize_t source_size,
//!                         uint8_t *output, usize_t *output_size,
//!                         usize_t output_size_max, int flags);
//! `usize_t` is 8 bytes with our build defines (XD3_USE_LARGESIZET=1, and on
//! Linux LP64 it is `unsigned long`; on _WIN32 the header uses uint64_t). The size
//! probe in build.rs compiles a C file that _Static_asserts
//! sizeof(usize_t)==8 && sizeof(xoff_t)==8 against xdelta3.h itself, and the Rust
//! `Xd3Size = u64` below carries the same assertion. A mismatch fails the build.

use std::error::Error;
use std::fmt;

/// The C `usize_t`. See module docs: enforced to be 8 bytes at compile time.
pub type Xd3Size = u64;

// Compile-time proof that our FFI integers match the C ABI we compiled xdelta3 with.
const _: () = assert!(std::mem::size_of::<Xd3Size>() == 8);

extern "C" {
    fn xd3_encode_memory(
        input: *const u8,
        input_size: Xd3Size,
        source: *const u8,
        source_size: Xd3Size,
        output: *mut u8,
        output_size: *mut Xd3Size,
        output_size_max: Xd3Size,
        flags: core::ffi::c_int,
    ) -> core::ffi::c_int;
}

/// `XD3_SEC_LZMA` (xdelta3.h flags enum): LZMA secondary compression, which is what
/// xdelta3 3.1+ writes by default and the only secondary rxdelta can decode.
pub const XD3_SEC_LZMA: i32 = 1 << 24;

/// Level bits live in bits 20..23 (xdelta3.h: `XD3_COMPLEVEL_SHIFT = 20`).
const COMPLEVEL_SHIFT: i32 = 20;

/// `XD3_NOCOMPRESS` (xdelta3.h): disable string matching — xdelta3's own `-0`.
pub const XD3_NOCOMPRESS: i32 = 1 << 13;

/// Build the `flags` value for a compression level, mirroring how xdelta3's CLI maps
/// `-1..-9` (xdelta3-main.h: `-0` ⇒ `XD3_NOCOMPRESS`, `-1..-9` ⇒ `XD3_COMPLEVEL_n`).
///
/// NOTE the honest scope: with `xd3_encode_memory` the level bits reach the **LZMA
/// preset** only (`xdelta3-lzma.h: preset = (flags & COMPLEVEL_MASK) >> SHIFT`); the
/// string matcher stays at xdelta3's built-in default config (`XD3_SMATCH_DEFAULT`,
/// which is what the CLI's default `-6` profile uses). Matching *speed* profiles
/// (the CLI's `-1` FASTEST ... `-9` SLOW) are not mirrored, because the memory API
/// does not expose `xd3_config::smatch_cfg`. Sizes below compare against the CLI.
pub fn flags_for_level(level: u32) -> Result<i32, Xd3SysError> {
    match level {
        0 => Ok(XD3_SEC_LZMA | XD3_NOCOMPRESS),
        // level is 1..=9 here, so the u32->i32 cast cannot overflow.
        1..=9 => Ok(XD3_SEC_LZMA | ((level as i32) << COMPLEVEL_SHIFT)),
        other => Err(Xd3SysError::InvalidLevel(other)),
    }
}

/// Errors from the encoder.
#[derive(Debug)]
pub enum Xd3SysError {
    /// C returned ENOSPC: the patch would not fit the output buffer we allocated.
    OutputBufferTooSmall,
    /// C returned any other failure. `message` is xdelta3's own `stream->msg` string,
    /// surfaced by the C side where available; `code` is the raw errno / xd3_rvalue.
    EncodeFailed { code: i32, message: &'static str },
    /// Level outside 0..=9 (xdelta3's CLI has -0..-9).
    InvalidLevel(u32),
    /// A length exceeded what the C ABI can express.
    InputTooLarge { which: &'static str, len: usize },
}

impl fmt::Display for Xd3SysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Xd3SysError::OutputBufferTooSmall => {
                write!(f, "xdelta3: patch did not fit the output buffer (ENOSPC)")
            }
            Xd3SysError::EncodeFailed { code, message } => {
                write!(f, "xdelta3 encode failed (code {code}): {message}")
            }
            Xd3SysError::InvalidLevel(l) => write!(
                f,
                "invalid xdelta3 compression level {l} (xdelta3 supports 0..=9, like its -0..-9)"
            ),
            Xd3SysError::InputTooLarge { which, len } => write!(
                f,
                "{which} size {len} bytes exceeds the 64-bit size xdelta3's ABI uses"
            ),
        }
    }
}

impl Error for Xd3SysError {}

/// Encode a VCDIFF (xdelta3) delta that turns `source` into `target`.
///
/// Mirrors `xdelta3 -e -<level> -s source target delta`:
/// * `source` may be empty (compression-only delta, like `xdelta3 -e` with no `-s`).
/// * `level` is xdelta3's own 0..=9 (0 = no string matching, xdelta3's `-0`).
///
/// RAM model, same as `create_bps`/`create_ips_file` today: the whole source and target
/// are in memory, and so is the output buffer. The C encoder itself streams in
/// `XD3_DEFAULT_WINSIZE` (8 MiB) windows, which is also comfortably below rxdelta's
/// 64 MiB per-window cap, so patches we create are always decodable window-wise.
pub fn encode(target: &[u8], source: &[u8], level: u32) -> Result<Vec<u8>, Xd3SysError> {
    let flags = flags_for_level(level)?;

    // The C ABI takes usize_t (u64). Guard before casting: a file larger than u64::MAX
    // is not expressible (and far past what a 32-bit host could allocate anyway).
    let target_len = u64::try_from(target.len()).map_err(|_| Xd3SysError::InputTooLarge {
        which: "target",
        len: target.len(),
    })?;
    let source_len = u64::try_from(source.len()).map_err(|_| Xd3SysError::InputTooLarge {
        which: "source",
        len: source.len(),
    })?;

    // Output buffer bound. Worst case is a delta of pure ADD runs, and the reference
    // Rust binding's bound `(input_len + src_len) * 2` is the convention the crate
    // community uses for `xd3_encode_memory`; we add slack for varint/window headers.
    // `xd3_process_memory` checks the bound strictly and returns ENOSPC (never writes
    // past `output_size_max`), so this is a sizing question, not a safety question.
    let cap = (target_len
        .saturating_add(source_len)
        .saturating_mul(2))
        .saturating_add(1 << 16);
    // Capacity only, never set_len: the C side writes, and we claim exactly the
    // byte count it reports (`out.set_len(written)` after a successful call).
    let mut out: Vec<u8> = Vec::with_capacity(
        usize::try_from(cap)
            .unwrap_or(usize::MAX)
            .min(usize::MAX / 2),
    );

    let mut written: Xd3Size = 0;
    let code = unsafe {
        xd3_encode_memory(
            target.as_ptr(),
            target_len,
            // An empty source is passed as a null pointer: that is how xdelta3's
            // xd3_process_memory distinguishes "no source" (`source != NULL` check).
            if source.is_empty() {
                std::ptr::null()
            } else {
                source.as_ptr()
            },
            source_len,
            out.as_mut_ptr(),
            &mut written,
            cap,
            flags,
        )
    };

    if code != 0 {
        return Err(if code == libc::ENOSPC {
            Xd3SysError::OutputBufferTooSmall
        } else {
            Xd3SysError::EncodeFailed {
                code,
                message: "see xdelta3.c xd3_rvalues / errno",
            }
        });
    }

    // Safety: the C encoder wrote exactly `written` bytes into our reserved capacity
    // (it validates against output_size_max and returns ENOSPC before overrunning).
    unsafe { out.set_len(usize::try_from(written).unwrap_or(usize::MAX)) };
    Ok(out)
}
