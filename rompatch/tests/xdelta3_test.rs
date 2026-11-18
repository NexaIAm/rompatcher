//! Integration test for xdelta3 streaming apply (Phase 3).
//!
//! Uses rxdelta's own `WindowBuilder` (copied from rxdelta's integration tests)
//! to construct known-good VCDIFF patches, then applies them with our
//! `apply_xdelta3()` streaming function and verifies the output is
//! bit-identical to the reference `rxdelta::apply()` output.

use std::fs;
use std::path::{Path, PathBuf};
use rompatch::xdelta::{apply_xdelta3, XdeltaOptions};
use rxdelta::checksum::Checksum;

// ---------------------------------------------------------------------------
// VCDIFF patch construction (copied from rxdelta's integration tests)
// ---------------------------------------------------------------------------

fn varint(mut v: u64) -> Vec<u8> {
    let mut digits = Vec::new();
    loop {
        digits.push((v & 0x7f) as u8);
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    digits.reverse();
    let mut out = Vec::new();
    for (i, d) in digits.iter().enumerate() {
        if i == digits.len() - 1 {
            out.push(*d);
        } else {
            out.push(*d | 0x80);
        }
    }
    out
}

struct WindowBuilder {
    win_ind: u8,
    src_len: Option<u64>,
    src_pos: Option<u64>,
    target: Vec<u8>,
    data: Vec<u8>,
    inst: Vec<u8>,
    addr: Vec<u8>,
    checksum: bool,
}

impl WindowBuilder {
    fn new() -> Self {
        WindowBuilder {
            win_ind: 0,
            src_len: None,
            src_pos: None,
            target: Vec::new(),
            data: Vec::new(),
            inst: Vec::new(),
            addr: Vec::new(),
            checksum: false,
        }
    }

    fn source(mut self, len: u64, pos: u64) -> Self {
        self.win_ind |= 1;
        self.src_len = Some(len);
        self.src_pos = Some(pos);
        self
    }

    /// NOTE: only valid with ADD/RUN windows — `copy()` leaves zeros in the
    /// local target buffer, so an adler32 over it would be wrong.
    /// Currently unused by these tests; kept so the builder mirrors the spec.
    #[allow(dead_code)]
    fn checksum(mut self) -> Self {
        self.win_ind |= 4;
        self.checksum = true;
        self
    }

    fn add(mut self, bytes: &[u8]) -> Self {
        self.inst.extend_from_slice(&[1]);
        self.inst.extend_from_slice(&varint(bytes.len() as u64));
        self.data.extend_from_slice(bytes);
        self.target.extend_from_slice(bytes);
        self
    }

    fn run(mut self, byte: u8, n: usize) -> Self {
        self.inst.extend_from_slice(&[0]);
        self.inst.extend_from_slice(&varint(n as u64));
        self.data.push(byte);
        self.target.extend(std::iter::repeat_n(byte, n));
        self
    }

    fn copy(mut self, addr: u64, size: u64) -> Self {
        self.inst.extend_from_slice(&[19]);
        self.inst.extend_from_slice(&varint(size));
        self.addr.extend_from_slice(&varint(addr));
        self.target.resize(self.target.len() + size as usize, 0);
        self
    }

    fn finish(self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.win_ind);
        if let (Some(len), Some(pos)) = (self.src_len, self.src_pos) {
            out.extend_from_slice(&varint(len));
            out.extend_from_slice(&varint(pos));
        }
        let enclen = 1
            + varint(self.target.len() as u64).len()
            + varint(self.data.len() as u64).len()
            + varint(self.inst.len() as u64).len()
            + varint(self.addr.len() as u64).len()
            + self.data.len()
            + self.inst.len()
            + self.addr.len()
            + if self.checksum { 4 } else { 0 };
        out.extend_from_slice(&varint(enclen as u64));
        out.extend_from_slice(&varint(self.target.len() as u64));
        out.push(0);
        out.extend_from_slice(&varint(self.data.len() as u64));
        out.extend_from_slice(&varint(self.inst.len() as u64));
        out.extend_from_slice(&varint(self.addr.len() as u64));
        if self.checksum {
            let cks = rxdelta::decoder::checksum::adler32(&self.target);
            out.extend_from_slice(&cks.to_be_bytes());
        }
        out.extend_from_slice(&self.data);
        out.extend_from_slice(&self.inst);
        out.extend_from_slice(&self.addr);
        out
    }
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

/// Create an isolated temp directory for a test. Each test must pass its
/// own name so directories don't collide when tests run in parallel.
fn temp_dir(test_name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rompatch_xd3_test_{}", test_name));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Apply a patch using the reference rxdelta::apply (ground truth).
fn reference_apply(delta: &[u8], source: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    rxdelta::apply(delta, source, &mut out, &rxdelta::ApplyOptions::default())
        .expect("reference apply failed");
    out
}

/// Apply a patch using our streaming function and return the output.
fn streaming_apply(source: &[u8], delta: &[u8], dir: &Path) -> Vec<u8> {
    let source_path = dir.join("source.bin");
    let patch_path = dir.join("test.xd3");
    let output_path = dir.join("output.bin");
    fs::write(&source_path, source).unwrap();
    fs::write(&patch_path, delta).unwrap();

    // Struct-update syntax (`..Default::default()`) so adding a field to
    // XdeltaOptions later does not break every test that builds one.
    // Default already gives: no verification, no hashes, no caller-owned bar.
    let opts = XdeltaOptions {
        // These tests patch a fresh source, so we want the real apply path,
        // not the idempotent shortcut.
        idempotent_skip: false,
        ..Default::default()
    };

    let report = apply_xdelta3(&source_path, &patch_path, &output_path, &opts)
        .expect("apply_xdelta3 failed");
    assert!(report.applied, "expected patch to be applied");

    fs::read(&output_path).unwrap()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Basic ADD-only patch: no source reference, just new data.
#[test]
fn test_streaming_add_only() {
    let dir = temp_dir("test_streaming_add_only");

    let mut delta = vec![0xD6, 0xC3, 0xC4, 0x00, 0x00];
    delta.extend_from_slice(&WindowBuilder::new().add(b"hello ").add(b"world").finish());

    // No source reference in the patch, so use an empty source file
    let source = b"";
    let output = streaming_apply(source, &delta, &dir);

    let expected = reference_apply(&delta, None);
    assert_eq!(output, expected, "ADD-only patch output mismatch");
    assert_eq!(output, b"hello world");

    let _ = fs::remove_dir_all(&dir);
}

/// COPY-from-source patch: references source bytes.
#[test]
fn test_streaming_copy_from_source() {
    let dir = temp_dir("test_streaming_copy_from_source");

    // The patch uses .source(8, 4) which means "source segment is 8 bytes,
    // starting at position 4 of the source file". So the source must be at
    // least 12 bytes (positions 0..11).
    let source = b"0123456789ab";

    let mut delta = vec![0xD6, 0xC3, 0xC4, 0x00, 0x00];
    delta.extend_from_slice(
        &WindowBuilder::new()
            .source(8, 4)
            .add(b"XYZ")
            .copy(2, 6)
            .finish(),
    );

    let output = streaming_apply(source, &delta, &dir);

    let expected = reference_apply(&delta, Some(source));
    assert_eq!(output, expected, "COPY patch output mismatch");
    // .add(b"XYZ") → "XYZ", then .copy(2, 6) copies 6 bytes from
    // position 2 of the source segment (i.e. source[4+2] = source[6]),
    // which is "6789ab".
    assert_eq!(output, b"XYZ6789ab");

    let _ = fs::remove_dir_all(&dir);
}

/// RUN + overlapping COPY patch.
#[test]
fn test_streaming_run_and_copy() {
    let dir = temp_dir("test_streaming_run_and_copy");

    let mut delta = vec![0xD6, 0xC3, 0xC4, 0x00, 0x00];
    delta.extend_from_slice(&WindowBuilder::new().run(b'Z', 5).copy(0, 4).finish());

    // No source reference in the patch
    let source = b"";
    let output = streaming_apply(source, &delta, &dir);

    let expected = reference_apply(&delta, None);
    assert_eq!(output, expected, "RUN/COPY patch output mismatch");
    assert_eq!(output, b"ZZZZZZZZZ");

    let _ = fs::remove_dir_all(&dir);
}

/// Multi-window patch: several windows in one file.
#[test]
fn test_streaming_multi_window() {
    let dir = temp_dir("test_streaming_multi_window");

    let mut delta = vec![0xD6, 0xC3, 0xC4, 0x00, 0x00];
    delta.extend_from_slice(&WindowBuilder::new().add(b"one-").finish());
    delta.extend_from_slice(&WindowBuilder::new().add(b"two").finish());

    // No source reference in the patch
    let source = b"";
    let output = streaming_apply(source, &delta, &dir);

    let expected = reference_apply(&delta, None);
    assert_eq!(output, expected, "multi-window patch output mismatch");
    assert_eq!(output, b"one-two");

    let _ = fs::remove_dir_all(&dir);
}

/// Larger patch (10KB) to exercise multi-window streaming.
#[test]
fn test_streaming_large_patch() {
    let dir = temp_dir("test_streaming_large_patch");

    // Build a ~10KB source with a deterministic pattern.
    let source: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();

    // Build a multi-window patch: 10 windows of 1000 bytes each.
    // Each window references 1000 bytes of the source starting at `start`.
    let mut delta = vec![0xD6, 0xC3, 0xC4, 0x00, 0x00];
    for w in 0..10 {
        let start = w * 1000;
        let chunk = &source[start..start + 1000];
        delta.extend_from_slice(
            &WindowBuilder::new()
                .source(1000, start as u64)
                .add(chunk)
                .finish(),
        );
    }

    let output = streaming_apply(&source, &delta, &dir);

    let expected = reference_apply(&delta, Some(&source));
    assert_eq!(output, expected, "large patch output mismatch");
    assert_eq!(output.len(), 10_000, "output size mismatch");

    let _ = fs::remove_dir_all(&dir);
}

/// Verify hash_file() returns the correct SHA-256.
#[test]
fn test_hash_file_matches_manual_sha256() {
    let dir = temp_dir("test_hash_file_matches_manual_sha256");

    // Same setup as test_streaming_copy_from_source: source must be
    // at least 12 bytes for .source(8, 4) to work.
    let source = b"0123456789ab";
    let mut delta = vec![0xD6, 0xC3, 0xC4, 0x00, 0x00];
    delta.extend_from_slice(
        &WindowBuilder::new()
            .source(8, 4)
            .add(b"XYZ")
            .copy(2, 6)
            .finish(),
    );

    let source_path = dir.join("source.bin");
    let patch_path = dir.join("hash.xd3");
    let output_path = dir.join("hash.out");
    fs::write(&source_path, source).unwrap();
    fs::write(&patch_path, &delta).unwrap();

    let opts = XdeltaOptions {
        idempotent_skip: false,
        ..Default::default()
    };

    let report = apply_xdelta3(&source_path, &patch_path, &output_path, &opts)
        .expect("apply_xdelta3 failed");
    assert!(report.applied);

    // Manually compute SHA-256 of the output
    let output = fs::read(&output_path).unwrap();
    let mut hasher = rxdelta::Sha256::new();
    hasher.update(&output);
    let expected_hash = rxdelta::encode_hex(&hasher.digest());

    // Compare with our hash_file()
    let computed_hash = rompatch::xdelta::hash_file(&output_path).unwrap();
    assert_eq!(
        computed_hash, expected_hash,
        "hash_file() does not match manual SHA-256"
    );

    let _ = fs::remove_dir_all(&dir);
}
