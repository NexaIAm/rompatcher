//! Acceptance gate for xdelta3-sys (DESIGN.md 4c §S1).
//!
//! THE ONE PROPERTY THIS CRATE MUST PROVE: bytes produced by the vendored xdelta3
//! encoder decode, bit-exactly, through **our** decoder — the pinned `rxdelta` v0.2.2
//! that rompatch ships. If this holds, `create-xd3` is a real patch producer for
//! rompatch, and DESIGN 4c's "does xdelta3's encode() produce a patch rxdelta can
//! decode?" question is answered by a test, not by an assumption.
//!
//! Byte comparisons never print buffers (DESIGN token rule): length, first differing
//! offset, byte values, diff count.

use xdelta3_sys::encode;

fn assert_bytes_eq(actual: &[u8], expected: &[u8], msg: &str) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "{msg}: length differs ({} vs {})",
        actual.len(),
        expected.len()
    );
    if let Some(i) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        let diffs = actual.iter().zip(expected).filter(|(a, b)| a != b).count();
        panic!(
            "{msg}: first diff at byte {i} (got {}, want {}), {diffs} byte(s) differ",
            actual[i], expected[i]
        );
    }
}

/// Deterministic pseudo-ROM bytes: compressible, not a single repeated byte, so patch
/// sizes stay realistic (same generator shape as rompatch/tests/vcdiff::pattern).
fn pattern(len: usize, salt: u64) -> Vec<u8> {
    (0..len).map(|i| ((i as u64 * 31 + salt) % 251) as u8).collect()
}

/// Decode with rxdelta — the decoder rompatch ships with.
fn rxdelta_decode(delta: &[u8], source: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    rxdelta::apply(
        delta,
        if source.is_empty() {
            None
        } else {
            Some(source)
        },
        &mut out,
        &rxdelta::ApplyOptions::default(),
    )
    .expect("rxdelta must decode what the vendored xdelta3 encoder produces");
    out
}

fn roundtrip(name: &str, source: &[u8], target: &[u8], level: u32) {
    let delta = encode(target, source, level).expect("encode");
    // rompatch's detect_format keys on these three bytes.
    assert!(
        delta.starts_with(&[0xD6, 0xC3, 0xC4]),
        "{name}: patch does not start with the VCDIFF magic"
    );
    let got = rxdelta_decode(&delta, source);
    assert_bytes_eq(&got, target, name);
    println!(
        "PASS {name}: level {level} source={} target={} patch={}",
        source.len(),
        target.len(),
        delta.len()
    );
}

#[test]
fn encode_decode_modify_same_length() {
    let s = pattern(200 * 1024, 101);
    let mut t = s.clone();
    t[1234] ^= 0xFF;
    t[100_000] ^= 0x42;
    roundtrip("modify-same-length", &s, &t, 9);
}

#[test]
fn encode_decode_grow_with_insert_and_append() {
    let s = pattern(200 * 1024, 102);
    let mut t: Vec<u8> = Vec::with_capacity(s.len() + 4096);
    t.extend_from_slice(&s[..100_000]);
    t.extend_from_slice(b"INSERTED-BLOCK");
    t.extend_from_slice(&s[100_000..]);
    t.extend_from_slice(b"-TAIL");
    roundtrip("grow", &s, &t, 9);
}

#[test]
fn encode_decode_shrink() {
    let s = pattern(200 * 1024, 103);
    let mut t = s.clone();
    t.truncate(150 * 1024);
    roundtrip("shrink", &s, &t, 9);
}

#[test]
fn encode_decode_empty_source_is_compression_only() {
    // No source at all: the null-pointer path in encode().
    let t = pattern(64 * 1024, 104);
    roundtrip("compression-only", &[], &t, 9);
}

#[test]
fn encode_decode_every_level() {
    // 0..=9 mirrors xdelta3's own -0..-9. Level 0 = XD3_NOCOMPRESS (no string matching).
    let s = pattern(120 * 1024, 105);
    let mut t = s.clone();
    t[5000] ^= 0x11;
    t.extend_from_slice(b"appended");
    for level in 0..=9 {
        roundtrip("levels", &s, &t, level);
    }
}

#[test]
fn encode_decode_multi_window_large_target() {
    // XD3_DEFAULT_WINSIZE is 8 MiB, so 12 MiB forces several windows; every window is
    // then well under rxdelta's DEFAULT_MAX_WINDOW (64 MiB) cap.
    let s = pattern(12 * 1024 * 1024, 106);
    let mut t = s.clone();
    for off in (0..12).map(|i| 1_000_000usize * (i + 1)) {
        t[off] ^= 0xA5;
    }
    roundtrip("multi-window-12MiB", &s, &t, 9);
}

#[test]
fn invalid_level_is_rejected_without_calling_c() {
    // Levels outside xdelta3's own range are refused in Rust, before any C call, so the
    // CLI can report them cleanly instead of forwarding garbage to the encoder.
    for bad in [10u32, 99, u32::MAX] {
        let err = encode(b"x", b"x", bad).expect_err("level must be rejected");
        match err {
            xdelta3_sys::Xd3SysError::InvalidLevel(l) => assert_eq!(l, bad),
            other => panic!("unexpected error for level {bad}: {other}"),
        }
    }
}
