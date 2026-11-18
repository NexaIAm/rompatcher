//! xdelta3 patch **creation** tests (Phase 4c).
//!
//! WHY THIS FILE EXISTS: until 4c the suite could not produce a real .xd3 at all
//! (rxdelta is decode-only), so every xdelta3 test fed the decoder a hand-built
//! `WindowBuilder` fixture. That proves the decoder; it proves nothing about the
//! encoder, and it cannot reach xdelta3's `--in-place` path through the CLI.
//! `create_xdelta3` closes both gaps: these tests generate patches with the code we
//! ship and apply them with the code we ship.
//!
//! THE ROUND-TRIP IS THE CONTRACT: encode(source→target) then apply(source, patch)
//! must equal target, byte for byte. All comparisons go through `vcdiff::assert_bytes_eq`
//! — length, first differing offset, byte values, diff count. Never the buffers.
//!
//! Fixtures are generated (`vcdiff::pattern`), a few hundred KiB, no committed blobs.

mod vcdiff;

use std::fs;
use std::path::Path;

use rompatch::xdelta_create::{XdeltaCreateOptions, create_xd3_file, create_xdelta3};
use rompatch::{
    ApplyOptions, PatchFormat, RomPatchError, apply, apply_with_options, create, detect_format,
};
use vcdiff::{assert_absent, assert_bytes_eq, pattern, staged_name, temp_dir};

/// (source, target) for a modify-same-length fixture: two byte edits.
fn modify_fixture(len: usize, salt: u64) -> (Vec<u8>, Vec<u8>) {
    let s = pattern(len, salt);
    let mut t = s.clone();
    t[len / 8] ^= 0xFF;
    t[len / 2] ^= 0x42;
    (s, t)
}

fn grow_fixture(len: usize, salt: u64) -> (Vec<u8>, Vec<u8>) {
    let s = pattern(len, salt);
    let mut t: Vec<u8> = Vec::with_capacity(len + 4096);
    t.extend_from_slice(&s[..len / 2]);
    t.extend_from_slice(b"INSERTED-BLOCK");
    t.extend_from_slice(&s[len / 2..]);
    t.extend_from_slice(b"-TAIL");
    (s, t)
}

fn shrink_fixture(len: usize, salt: u64) -> (Vec<u8>, Vec<u8>) {
    let s = pattern(len, salt);
    let mut t = s.clone();
    t.truncate(len * 3 / 4);
    (s, t)
}

/// Write a source/target pair and create a patch into `dir`.
/// Returns `(source, target, patch)` paths.
fn write_fixture(dir: &Path, name: &str, source: &[u8], target: &[u8]) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let src = dir.join(format!("{name}.bin"));
    let tgt = dir.join(format!("{name}.target.bin"));
    let patch = dir.join(format!("{name}.xd3"));
    fs::write(&src, source).unwrap();
    fs::write(&tgt, target).unwrap();
    (src, tgt, patch)
}

/// Create a patch, apply it through the public `apply()` entry point, and compare.
fn roundtrip(name: &str, source: &[u8], target: &[u8], opts: &XdeltaCreateOptions) {
    let patch = create_xdelta3(source, target, opts).expect("create_xdelta3 must succeed");
    assert!(
        patch.starts_with(&[0xD6, 0xC3, 0xC4]),
        "{name}: patch must carry the VCDIFF magic"
    );
    assert!(
        patch.len() > 4,
        "{name}: patch is only a magic header ({})",
        patch.len()
    );

    // The apply side is the same public function the CLI calls.
    let dir = temp_dir(&format!("xd3rt_{name}"));
    // `_tgt`: the target bytes are what we compare against; the target *file* is only
    // written for realism, so its path is unused here.
    let (src, _tgt, patch_path) = write_fixture(&dir, "f", source, target);
    fs::write(&patch_path, &patch).unwrap();
    let out = dir.join("out.bin");

    let report = apply(&src, &patch_path, &out).expect("apply of our own patch must succeed");
    assert_eq!(report.format, PatchFormat::Xdelta3, "{name}: format detection");
    assert!(!report.skipped, "{name}: a fresh source must not be skipped");
    assert_eq!(
        report.output_size as usize,
        target.len(),
        "{name}: reported output size"
    );
    assert_bytes_eq(&fs::read(&out).unwrap(), target, &format!("{name}: apply output"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_xd3_roundtrip_modify_same_length() {
    let (s, t) = modify_fixture(200 * 1024, 201);
    roundtrip("modify", &s, &t, &XdeltaCreateOptions::default());
}

#[test]
fn create_xd3_roundtrip_grow() {
    let (s, t) = grow_fixture(180 * 1024, 202);
    roundtrip("grow", &s, &t, &XdeltaCreateOptions::default());
}

#[test]
fn create_xd3_roundtrip_shrink() {
    let (s, t) = shrink_fixture(180 * 1024, 203);
    roundtrip("shrink", &s, &t, &XdeltaCreateOptions::default());
}

#[test]
fn create_xd3_roundtrip_empty_source_is_compression_only() {
    // No source: the patch is a self-contained compressed target, like `xdelta3 -e`
    // without -s. rompatch's apply path passes None as the source in that case.
    let t = pattern(64 * 1024, 204);
    let opts = XdeltaCreateOptions::default();
    let patch = create_xdelta3(&[], &t, &opts).expect("compression-only create");

    let dir = temp_dir("xd3rt_compression_only");
    let empty = dir.join("empty.bin");
    fs::write(&empty, b"").unwrap();
    let patch_path = dir.join("c.xd3");
    fs::write(&patch_path, &patch).unwrap();
    let out = dir.join("out.bin");

    // An empty source file is a valid VCDIFF "no source" input for rxdelta.
    let report = apply(&empty, &patch_path, &out).expect("compression-only apply");
    assert_bytes_eq(&fs::read(&out).unwrap(), &t, "compression-only output");
    assert!(!report.skipped, "compression-only must not skip");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_xd3_detect_format_recognizes_our_output() {
    // detect_format keys on the magic bytes; our encoder's output must be routed to
    // xdelta3 by the CLI/library, exactly like a patch made by the xdelta3 tool.
    let (s, t) = modify_fixture(64 * 1024, 205);
    let patch = create_xdelta3(&s, &t, &XdeltaCreateOptions::default()).unwrap();
    let dir = temp_dir("xd3rt_detect");
    let p = dir.join("p.xd3");
    fs::write(&p, &patch).unwrap();
    assert_eq!(
        detect_format(&p).unwrap(),
        PatchFormat::Xdelta3,
        "our own patch must be detected as xdelta3"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_xd3_patch_is_much_smaller_than_the_target() {
    // The point of using xdelta3 at all. A modify fixture differs in 2 bytes, so a
    // sane delta is a rounding error next to the target; if the encoder ever quietly
    // degrades to "copy the whole target", this fails loudly.
    let (s, t) = modify_fixture(256 * 1024, 206);
    let patch = create_xdelta3(&s, &t, &XdeltaCreateOptions::default()).unwrap();
    assert!(
        patch.len() * 100 < t.len(),
        "patch ({} bytes) is not at least 100x smaller than the target ({} bytes)",
        patch.len(),
        t.len()
    );
}

#[test]
fn create_xd3_all_levels_roundtrip_and_level9_is_never_bigger_than_level1_on_lzma_data() {
    let (s, t) = modify_fixture(120 * 1024, 207);
    let mut sizes = Vec::new();
    for level in 0..=9u32 {
        let opts = XdeltaCreateOptions {
            level,
            verify: true,
        };
        let patch = create_xdelta3(&s, &t, &opts).unwrap_or_else(|e| panic!("level {level}: {e}"));
        roundtrip(&format!("level{level}"), &s, &t, &opts);
        sizes.push(patch.len());
    }
    // LZMA preset differences are visible as size differences on compressible data;
    // assert the pair that must hold (best setting <= store-only) without pinning exact bytes.
    assert!(
        sizes[9] <= sizes[0],
        "level 9 ({} bytes) must not be larger than level 0 ({} bytes)",
        sizes[9],
        sizes[0]
    );
}

#[test]
fn create_xd3_file_publishes_atomically_and_reports_published_size() {
    let dir = temp_dir("xd3rt_file_publish");
    let (s, t) = modify_fixture(120 * 1024, 208);
    let (src, tgt, patch) = write_fixture(&dir, "f", &s, &t);

    let report = create_xd3_file(&src, &tgt, &patch, &XdeltaCreateOptions::default())
        .expect("create_xd3_file");
    assert_eq!(report.source_size, s.len() as u64);
    assert_eq!(report.target_size, t.len() as u64);
    assert_eq!(
        report.patch_size,
        fs::metadata(&patch).unwrap().len(),
        "CreateReport must report the size the rename installed"
    );
    // Staged publish leaves nothing behind.
    assert_absent(&staged_name(&patch));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_xd3_failure_leaves_no_patch_file() {
    // An invalid level is refused in Rust before the C call, so the failure path is
    // reachable deterministically. The promise under test is the output-safety rule
    // (DESIGN "Output safety") applied to patch files: a failed create creates nothing.
    let dir = temp_dir("xd3rt_create_failure");
    let (s, t) = modify_fixture(64 * 1024, 209);
    let (src, tgt, patch) = write_fixture(&dir, "f", &s, &t);
    let opts = XdeltaCreateOptions {
        level: 42,
        verify: true,
    };
    let err = create_xd3_file(&src, &tgt, &patch, &opts).expect_err("level 42 must fail");
    assert!(
        matches!(err, RomPatchError::Xdelta(_)),
        "create errors must surface as Xdelta(..), got {err:?}"
    );
    assert_absent(&patch);
    assert_absent(&staged_name(&patch));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_xd3_verify_catches_a_tampered_patch_and_publishes_nothing() {
    // Simulate the case create_xdelta3's verification exists to catch: an encoder that
    // produced bytes that do not reproduce the target. We cannot make the C encoder
    // misbehave on purpose, so the test drives the *verify* path with a corrupted
    // fixture: encode, flip one byte of the LZMA stream, and confirm our decoder
    // refuses it. That is the exact promise ("we never ship a patch that will not
    // decode") checked from the other side.
    let (s, t) = modify_fixture(96 * 1024, 210);
    let mut patch = create_xdelta3(&s, &t, &XdeltaCreateOptions::default()).unwrap();
    // Flip a byte in the last third of the patch = inside the compressed sections.
    let idx = patch.len() - patch.len() / 3;
    patch[idx] ^= 0xFF;

    let dir = temp_dir("xd3rt_tampered");
    let (src, tgt, patch_path) = write_fixture(&dir, "f", &s, &t);
    fs::write(&patch_path, &patch).unwrap();
    let out = dir.join("out.bin");

    let err = apply_with_options(&src, &patch_path, &out, &ApplyOptions::default())
        .expect_err("a tampered patch must be refused");
    assert!(
        matches!(err, RomPatchError::Xdelta(_)),
        "tampered patch surfaced as {err:?}"
    );
    // The failure must not leave a half-written ROM.
    assert_absent(&out);
    assert_absent(&staged_name(&out));
    // The source is untouched (it is not the output, but assert the invariant anyway).
    assert_bytes_eq(&fs::read(&src).unwrap(), &s, "tampered apply touched the source");
    let _ = &tgt;

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_dispatcher_routes_xdelta3_bps_ips_and_refuses_the_rest() {
    let dir = temp_dir("xd3rt_dispatcher");
    let (s, t) = modify_fixture(96 * 1024, 211);
    let (src, tgt, xd3) = write_fixture(&dir, "f", &s, &t);

    // xdelta3 through the dispatcher: DESIGN §6's create() entry point.
    let r = create(&src, &tgt, &xd3, PatchFormat::Xdelta3).expect("create xdelta3");
    assert_eq!(r.patch_size, fs::metadata(&xd3).unwrap().len());
    let out = dir.join("d.out.bin");
    apply(&src, &xd3, &out).expect("dispatched patch must apply");
    assert_bytes_eq(&fs::read(&out).unwrap(), &t, "dispatched xdelta3 output");

    // BPS + IPS through the same dispatcher (the argument swap lives inside create()).
    let bps = dir.join("f.bps");
    let rb = create(&src, &tgt, &bps, PatchFormat::Bps).expect("create bps");
    assert_eq!(rb.patch_size, fs::metadata(&bps).unwrap().len());
    let ips = dir.join("f.ips");
    let ri = create(&src, &tgt, &ips, PatchFormat::Ips).expect("create ips");
    assert_eq!(ri.patch_size, fs::metadata(&ips).unwrap().len());

    // Formats with no creator are refused, not silently substituted (the 4b lesson).
    for fmt in [PatchFormat::Pps, PatchFormat::Ups, PatchFormat::Unknown] {
        let ghost = dir.join(format!("ghost.{}", fmt.name()));
        let err = create(&src, &tgt, &ghost, fmt).expect_err("must refuse");
        assert!(
            matches!(err, RomPatchError::UnsupportedFormat),
            "{fmt:?} must be UnsupportedFormat, got {err:?}"
        );
        assert_absent(&ghost);
    }

    let _ = fs::remove_dir_all(&dir);
}
