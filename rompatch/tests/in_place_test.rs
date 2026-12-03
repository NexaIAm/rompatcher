//! In-place patching tests (Phase 4a, `--in-place`).
//!
//! The contract this file protects has two halves, and both matter:
//!
//!   * **Refuse rather than corrupt.** A job that would write onto its own source
//!     without opting into `--in-place` fails with `SourceIsOutput` and leaves the
//!     source byte-for-byte intact (asserted in `output_test.rs`, and the batch
//!     variant below).
//!   * **When you do opt in, do it safely.** xdelta3 rewrites through rxdelta's
//!     journalled two-phase write-back: decode everything while the source is
//!     untouched, journal the ranges about to be overwritten, fsync, only then
//!     write. `expect_before` is the check that can still *stop* a wrong patch.
//!
//! Journal recovery is tested by planting a journal by hand (`vcdiff::plant_journal`)
//! and tearing the source (`vcdiff::tear_file`). That is deliberately not a real
//! process kill: what we need to prove is that rompatch finds a leftover journal,
//! replays it *before* handing the file to a patcher, and reports that it did.

mod vcdiff;

use std::fs;

use rompatch::xdelta_create::{XdeltaCreateOptions, create_xdelta3};
use rompatch::{
    apply_with_options, recover_in_place, ApplyOptions, BatchJob, BatchOptions, JobStatus,
    RomPatchError,
};
use vcdiff::{
    assert_absent, assert_bytes_eq, assert_bytes_ne, fixture, journal_name,
    patch_that_fails_midstream, pattern, plant_journal, sha256_hex, staged_name, tear_file,
    temp_dir, vcdiff_header, WindowBuilder,
};

fn in_place() -> ApplyOptions {
    ApplyOptions {
        in_place: true,
        ..no_verify()
    }
}

fn no_verify() -> ApplyOptions {
    ApplyOptions {
        verify: false,
        idempotent_skip: false,
        expect_before: None,
        expect_after: None,
        in_place: false,
        force_format: None,
        allow_overwrite: false,
    }
}

/// A patch whose target is *smaller* than its source: copy only the first `n`
/// bytes. In-place mode has to shrink the file, which is the direction where a
/// naive truncate-then-write would destroy data that is not recoverable.
fn shrink_patch(source: &[u8], keep: usize) -> Vec<u8> {
    let mut delta = vcdiff_header();
    let (window, _) = WindowBuilder::new()
        .source(source.len() as u64, 0)
        .copy(0, keep as u64)
        .finish();
    delta.extend_from_slice(&window);

    // Ground truth from the decoder itself, same as every other fixture here.
    let mut target = Vec::new();
    rxdelta::apply(
        &delta,
        Some(source),
        &mut target,
        &rxdelta::ApplyOptions::default(),
    )
    .expect("shrink fixture must decode");

    let _ = target; // target is `source[..keep]`; asserted via the file below
    delta
}

// ---------------------------------------------------------------------------
// The happy path
// ---------------------------------------------------------------------------

/// `--in-place` rewrites the source and nothing else: no sibling output, no
/// staged `.part`, no leftover journal.
///
/// Note the fixture's target is LARGER than the source (source + suffix), so this
/// also covers the growing direction: the file is extended, and the extension is
/// journaled as "no original data here" so a rollback can truncate it away again.
#[test]
fn test_in_place_apply_is_journalled_and_correct() {
    let dir = temp_dir("ip_happy");
    let f = fixture(&dir, "game", 256 * 1024, 1, "-PATCHED");
    let source_before = fs::read(&f.source).unwrap();

    let report = apply_with_options(&f.source, &f.patch, &f.source, &in_place())
        .expect("in-place apply");

    assert!(report.in_place, "the report must say it rewrote the source");
    assert!(!report.skipped);
    assert_eq!(
        report.output_size,
        f.expected_bytes.len() as u64,
        "output size must be the new file size"
    );

    // The source file now holds the patched ROM...
    assert_bytes_eq(&fs::read(&f.source).unwrap(), &f.expected_bytes, "source not patched");
    // ...and its size really changed on disk.
    assert_eq!(fs::metadata(&f.source).unwrap().len(), f.expected_bytes.len() as u64);

    // No new file appeared next to it: `--in-place` does not also write an output.
    let sibling = dir.join("game.patched.bin");
    assert_absent(&sibling);
    // A completed in-place write consumes its journal, and never leaves the staged
    // temp behind either.
    assert_absent(&journal_name(&f.source));
    assert_absent(&staged_name(&f.source));

    // Sanity: the source really was the unpatched ROM before we started.
    assert_bytes_eq(&source_before, &f.source_bytes, "fixture source drifted");

    let _ = fs::remove_dir_all(&dir);
}

/// Shrinking in place: a target smaller than the source must leave exactly the
/// kept prefix and no trailing garbage, and must not need a journal afterwards.
#[test]
fn test_in_place_shrink_resizes_the_file() {
    let dir = temp_dir("ip_shrink");
    let source_bytes = pattern(128 * 1024, 7);
    let keep = 40 * 1024;

    let source = dir.join("game.bin");
    fs::write(&source, &source_bytes).unwrap();
    let patch = dir.join("shrink.xd3");
    fs::write(&patch, shrink_patch(&source_bytes, keep)).unwrap();

    let report = apply_with_options(&source, &patch, &source, &in_place()).expect("in-place shrink");

    assert!(report.in_place);
    assert_eq!(report.output_size, keep as u64);
    assert_eq!(fs::metadata(&source).unwrap().len(), keep as u64);
    assert_bytes_eq(&fs::read(&source).unwrap(), &source_bytes[..keep], "shrink wrote the wrong bytes");
    assert_absent(&journal_name(&source));

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// A .xd3 generated by OUR OWN encoder (Phase 4c)
//
// These two tests were impossible before 4c: rxdelta is decode-only, so the suite had
// never held a real LZMA .xd3 built by code we ship. The hand-built WindowBuilder
// fixtures prove the decoder; these prove the encoder against the in-place path, and
// the inode assertion below is the property only the *journalled* path can give.
// ---------------------------------------------------------------------------

#[test]
fn test_generated_xd3_in_place_keeps_the_inode_and_leaves_no_stray_files() {
    let dir = temp_dir("ip_generated_xd3");
    let source_bytes = pattern(200 * 1024, 11);
    let mut target_bytes = source_bytes.clone();
    target_bytes[1000] ^= 0xFF;
    target_bytes[150_000] ^= 0x42;
    target_bytes.extend_from_slice(b"-APPENDED-TAIL");

    let source = dir.join("game.bin");
    fs::write(&source, &source_bytes).unwrap();
    let patch = dir.join("real.xd3");
    fs::write(
        &patch,
        create_xdelta3(&source_bytes, &target_bytes, &XdeltaCreateOptions::default())
            .expect("create_xdelta3"),
    )
    .unwrap();

    // A hard link to the source: the journalled in-place path rewrites the file
    // itself, so the *other* name must see the patched bytes too. (BPS/IPS go through
    // a staged rename, which replaces the inode — that is asserted in output_test.rs.)
    let link = dir.join("hardlink.bin");
    if fs::hard_link(&source, &link).is_err() {
        // Filesystem without hard links (some CI containers / 9p mounts) — same
        // self-skip rule as output_test.rs.
        eprintln!("skipping: hard_link not supported here");
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let report = apply_with_options(&source, &patch, &source, &in_place())
        .expect("in-place apply of a generated .xd3");

    assert!(report.in_place, "apply_inner must report in_place");
    assert_eq!(report.output_size, target_bytes.len() as u64);
    assert_bytes_eq(
        &fs::read(&source).unwrap(),
        &target_bytes,
        "generated .xd3 in-place wrote the wrong bytes",
    );
    // The inode survived, so the hard link sees the same new content.
    assert_bytes_eq(
        &fs::read(&link).unwrap(),
        &target_bytes,
        "journalled in-place must keep the inode so hard links see the new bytes",
    );
    assert_absent(&journal_name(&source));
    assert_absent(&staged_name(&source));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_generated_xd3_in_place_is_a_real_idempotent_skip() {
    // rxdelta's idempotent skip is a hash comparison inside its decoder, and a patch
    // built by our encoder is the first fixture that lets an in-place job reach it
    // with a real LZMA .xd3: apply once, apply twice, and the second run must write
    // nothing at all (the source IS the patched ROM).
    let dir = temp_dir("ip_generated_skip");
    let source_bytes = pattern(120 * 1024, 12);
    let mut target_bytes = source_bytes.clone();
    target_bytes[4096] ^= 0x5A;

    let source = dir.join("game.bin");
    fs::write(&source, &source_bytes).unwrap();
    let patch = dir.join("real.xd3");
    fs::write(
        &patch,
        create_xdelta3(&source_bytes, &target_bytes, &XdeltaCreateOptions::default())
            .expect("create_xdelta3"),
    )
    .unwrap();

    let first = apply_with_options(&source, &patch, &source, &in_place()).expect("first apply");
    assert!(first.in_place);

    // Skip needs THREE things set, and `..in_place()` provides only one of them:
    //   * idempotent_skip: true  (no_verify() turns it off),
    //   * verify: true,          (apply_xdelta3 only passes expect_after when
    //                             verify_output || idempotent_skip — with --no-verify
    //                             the hash is dropped and skip cannot fire),
    //   * expect_after: the target hash, which is what rxdelta compares the SOURCE
    //                             against to know it already IS the target.
    // Leaving any out does not merely disable the skip: the patch is then re-decoded
    // against an already-patched source, and the window checksum fails. That is the
    // honest shape of "re-applying a patch to a patched file", so it is worth the comment.
    let opts = ApplyOptions {
        verify: true,
        idempotent_skip: true,
        expect_before: None,
        expect_after: Some(sha256_hex_from(&target_bytes)),
        in_place: true,
        force_format: None,
        allow_overwrite: false,
    };
    let second = apply_with_options(&source, &patch, &source, &opts).expect("second apply");
    assert!(second.skipped, "a source that is already the target must skip");
    assert_eq!(second.output_size, 0, "a skip writes nothing");
    assert_bytes_eq(
        &fs::read(&source).unwrap(),
        &target_bytes,
        "a skip must leave the file exactly as it was",
    );
    assert_absent(&journal_name(&source));

    let _ = fs::remove_dir_all(&dir);
}

/// SHA-256 of bytes in memory (`vcdiff::sha256_hex` takes a path).
fn sha256_hex_from(bytes: &[u8]) -> String {
    use rxdelta::checksum::Checksum;
    let mut h = rxdelta::Sha256::new();
    h.update(bytes);
    rxdelta::encode_hex(&h.digest())
}

// ---------------------------------------------------------------------------
// Verification, in-place: which check protects what
// ---------------------------------------------------------------------------

/// `--expect-before` is the only check that can stop a wrong patch *before* the
/// file is touched. This is the guarantee `--in-place` rests on.
#[test]
fn test_in_place_expect_before_mismatch_leaves_source_untouched() {
    let dir = temp_dir("ip_expect_before");
    let f = fixture(&dir, "game", 128 * 1024, 2, "-PATCHED");

    let opts = ApplyOptions {
        verify: true,
        idempotent_skip: false,
        expect_before: Some(sha256_hex(&f.expected)), // the WRONG hash: that is the target's
        expect_after: Some(sha256_hex(&f.expected)),
        in_place: true,
        force_format: None,
        allow_overwrite: false,
    };

    let err = apply_with_options(&f.source, &f.patch, &f.source, &opts)
        .expect_err("a source hash that does not match must fail");

    match err {
        RomPatchError::Xdelta(ref e) => {
            let msg = e.to_string();
            assert!(msg.contains("source"), "expected a source-phase mismatch: {msg}");
        }
        other => panic!("expected an xdelta error, got {other:?}"),
    }

    // The whole point: the source is still the original ROM, byte for byte.
    assert_bytes_eq(&fs::read(&f.source).unwrap(), &f.source_bytes, "expect_before failed AFTER writing");
    assert_absent(&journal_name(&f.source));

    let _ = fs::remove_dir_all(&dir);
}

/// A correct `--expect-before` lets the apply run and reports verification.
#[test]
fn test_in_place_expect_before_match_applies() {
    let dir = temp_dir("ip_expect_before_ok");
    let f = fixture(&dir, "game", 128 * 1024, 3, "-PATCHED");

    let opts = ApplyOptions {
        verify: true,
        idempotent_skip: false,
        expect_before: Some(sha256_hex(&f.source)),
        expect_after: None,
        in_place: true,
        force_format: None,
        allow_overwrite: false,
    };

    let report = apply_with_options(&f.source, &f.patch, &f.source, &opts).expect("in-place apply");
    assert!(report.source_verified, "verification should be reported");
    assert!(report.in_place);
    assert_bytes_eq(&fs::read(&f.source).unwrap(), &f.expected_bytes, "in-place apply wrong");

    let _ = fs::remove_dir_all(&dir);
}

/// THE CAVEAT, pinned in a test so it can never become folklore: rxdelta verifies
/// `expect_after` **after** the write-back. So with `--in-place`, a decodable-but-
/// wrong patch is applied, *then* reported as a mismatch — the source now holds the
/// unexpected content, and there is nothing to roll back to (the journal covered
/// write failures, not a wrong-but-successful write).
///
/// This is why the CLI warns loudly when `--in-place` has no `--expect-before`.
#[test]
fn test_in_place_expect_after_mismatch_is_reported_after_the_write() {
    let dir = temp_dir("ip_expect_after_caveat");
    let f = fixture(&dir, "game", 128 * 1024, 4, "-PATCHED");

    let opts = ApplyOptions {
        verify: true,
        idempotent_skip: false,
        expect_before: None,
        expect_after: Some(sha256_hex(&f.source)), // source hash where the target's belongs
        in_place: true,
        force_format: None,
        allow_overwrite: false,
    };

    let err = apply_with_options(&f.source, &f.patch, &f.source, &opts)
        .expect_err("an impossible output hash must fail the job");
    match err {
        RomPatchError::Xdelta(ref e) => {
            let msg = e.to_string();
            assert!(msg.contains("output"), "expected an output-phase mismatch: {msg}");
        }
        other => panic!("expected an xdelta error, got {other:?}"),
    }

    // Documented post-verify behaviour: the file *was* rewritten, then the hash
    // check failed. If rxdelta ever moves this check before the write, this
    // assertion is what tells us the contract improved.
    assert_bytes_eq(
        &fs::read(&f.source).unwrap(),
        &f.expected_bytes,
        "post-write verify leaves the patched content in place (documented caveat)",
    );
    // The journal is consumed either way; a completed write is not "half-done".
    assert_absent(&journal_name(&f.source));

    let _ = fs::remove_dir_all(&dir);
}

/// Idempotent skip works in-place too, and skips *before* decoding: an
/// already-patched source is returned untouched, with no journal and no write.
#[test]
fn test_in_place_idempotent_skip_writes_nothing() {
    let dir = temp_dir("ip_skip");
    let f = fixture(&dir, "game", 64 * 1024, 5, "-PATCHED");

    // Patch once normally, so the source already holds the target...
    let out = dir.join("first.patched.bin");
    apply_with_options(&f.source, &f.patch, &out, &no_verify()).expect("warm-up apply");

    let already = dir.join("already.bin");
    fs::write(&already, fs::read(&out).unwrap()).unwrap();

    let opts = ApplyOptions {
        verify: true,
        idempotent_skip: true,
        expect_before: None,
        expect_after: Some(sha256_hex(&f.expected)),
        in_place: true,
        force_format: None,
        allow_overwrite: false,
    };

    let before = fs::read(&already).unwrap();
    let report = apply_with_options(&already, &f.patch, &already, &opts).expect("skip must succeed");

    assert!(report.skipped, "already-patched source must skip");
    assert!(report.in_place, "a skipped in-place job is still an in-place job");
    assert_eq!(report.output_size, 0);
    assert_bytes_eq(&fs::read(&already).unwrap(), &before, "skipped job must not touch the file");
    assert_absent(&journal_name(&already));

    let _ = fs::remove_dir_all(&dir);
}

/// A patch that dies mid-decode must leave an in-place source completely untouched:
/// phase 1 (decode) happens before the file is ever opened for writing.
#[test]
fn test_in_place_decode_failure_leaves_source_intact() {
    let dir = temp_dir("ip_decode_failure");
    let f = fixture(&dir, "game", 64 * 1024, 6, "-PATCHED");

    // Two-window patch: window 1 decodes, window 2 has a flipped adler32.
    let (bad_patch, bytes_written) = patch_that_fails_midstream();
    let bad = dir.join("bad.xd3");
    fs::write(&bad, &bad_patch).unwrap();

    let err = apply_with_options(&f.source, &bad, &f.source, &in_place())
        .expect_err("a corrupt window must fail the job");
    assert!(matches!(err, RomPatchError::Xdelta(_)), "got {err:?}");
    assert!(bytes_written > 0, "fixture must write bytes before failing");

    // In staged mode those 4096 bytes had to be deleted. In in-place mode they were
    // never written at all: nothing reaches the file until every window decoded.
    assert_bytes_eq(&fs::read(&f.source).unwrap(), &f.source_bytes, "decode failure modified the source");
    assert_eq!(fs::metadata(&f.source).unwrap().len(), f.source_bytes.len() as u64);
    assert_absent(&journal_name(&f.source));
    assert_absent(&staged_name(&f.source));

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Journal recovery
// ---------------------------------------------------------------------------

/// Plant a journal, tear the source the way a crash would, and check that
/// `recover_in_place()` puts the original file back, byte for byte, and consumes
/// the journal.
///
/// This is the shrink case (64 KiB -> 16 KiB): the head was overwritten with new
/// content and the tail was truncated away. Without the journal both are gone.
#[test]
fn test_recover_restores_a_torn_shrink() {
    let dir = temp_dir("ip_recover_shrink");
    let source = dir.join("game.bin");
    let original = pattern(64 * 1024, 11);
    fs::write(&source, &original).unwrap();

    // The journal for "the first 4 KiB slot is about to be rewritten, and the file
    // is about to shrink to 16 KiB".
    //
    // WHY the tail record is not optional: rxdelta's own `write_journal()` gives the
    // shrink tail `[target_len, orig_len)` its own backup records, because truncating
    // destroys data it never wrote. A journal that only covers the rewritten head
    // restores the head and the length but NOT the tail — which is exactly what this
    // fixture got wrong the first time it ran ("first diff at byte 16384").
    plant_journal(
        &source,
        original.len() as u64,
        &[
            (0, &original[..4096]),
            (16 * 1024, &original[16 * 1024..]), // the tail the truncate destroys
        ],
    );
    assert!(journal_name(&source).exists());

    // Simulate the crash: new bytes at the head, tail truncated away.
    tear_file(&source, 0, 4096, 0xFF, 16 * 1024);
    let torn = fs::read(&source).unwrap();
    assert_eq!(torn.len(), 16 * 1024);
    assert_bytes_ne(&torn, &original, "fixture must actually tear the file");

    // Recover.
    let recovered = recover_in_place(&source).expect("recovery");
    assert!(recovered, "a journal was present, so something must have been replayed");
    assert_bytes_eq(
        &fs::read(&source).unwrap(),
        &original,
        "recovery did not restore the original",
    );
    assert_absent(&journal_name(&source));

    // Idempotent: a second run finds nothing to do and says so.
    assert!(
        !recover_in_place(&source).expect("second recovery"),
        "no journal should remain after a successful replay"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// The grow case: the file was extended before the run died. Recovery has to
/// truncate it back to the original length as well as restoring the recorded bytes.
#[test]
fn test_recover_restores_a_torn_grow() {
    let dir = temp_dir("ip_recover_grow");
    let source = dir.join("game.bin");
    let original = pattern(16 * 1024, 13);
    fs::write(&source, &original).unwrap();

    // A real journal has NO record for a grown range: `append_journal_record()`
    // clamps to `orig_len`, and there is no original data in an extension. So the
    // grow case is a pure length rollback — which is the part worth testing, and
    // why the head record below is the only record we plant.
    plant_journal(&source, original.len() as u64, &[(0, &original[..4096])]);
    // Torn: head rewritten with new content, file extended past the original end.
    tear_file(&source, 0, 4096, 0xAB, 32 * 1024);
    assert_eq!(fs::metadata(&source).unwrap().len(), 32 * 1024);

    assert!(recover_in_place(&source).expect("recovery"));
    assert_eq!(fs::metadata(&source).unwrap().len(), original.len() as u64);
    assert_bytes_eq(&fs::read(&source).unwrap(), &original, "grow recovery wrong");

    let _ = fs::remove_dir_all(&dir);
}

/// The chosen behaviour: a stale journal is healed **automatically before
/// the patch runs**, and rompatch *tells* the user it happened. Without this, an
/// interrupted run would leave the collection quietly patched from a torn base.
#[test]
fn test_stale_journal_is_recovered_before_the_apply_and_reported() {
    let dir = temp_dir("ip_stale_then_apply");
    let f = fixture(&dir, "game", 64 * 1024, 14, "-PATCHED");

    // Plant a real journal for the first changed slot, then tear that slot.
    let head_len = 8192;
    plant_journal(
        &f.source,
        f.source_bytes.len() as u64,
        &[(0, &f.source_bytes[..head_len])],
    );
    tear_file(&f.source, 0, head_len, 0x5A, f.source_bytes.len() as u64);
    let torn = fs::read(&f.source).unwrap();
    assert_bytes_ne(&torn, &f.source_bytes, "fixture must actually tear the file");

    // The apply must succeed anyway: recovery first, then a clean patch.
    let report = apply_with_options(&f.source, &f.patch, &f.source, &in_place())
        .expect("apply must recover the torn source and continue");

    assert!(
        report.journal_recovered,
        "the CLI/table needs to know a journal was replayed"
    );
    assert!(report.in_place);
    // The result is the *correct* patched ROM computed from the recovered original,
    // not from the torn bytes.
    assert_bytes_eq(&fs::read(&f.source).unwrap(), &f.expected_bytes, "recovery-then-patch wrong");
    assert_absent(&journal_name(&f.source));

    let _ = fs::remove_dir_all(&dir);
}

/// A journal is healed even when this job is not an in-place job at all (and even
/// for a format that has no journals of its own). A leftover journal is a fact about
/// the source file, so we fix it before any patcher reads it.
#[test]
fn test_journal_is_healed_before_a_non_in_place_job_too() {
    let dir = temp_dir("ip_recover_non_in_place");
    let f = fixture(&dir, "game", 64 * 1024, 15, "-PATCHED");

    plant_journal(
        &f.source,
        f.source_bytes.len() as u64,
        &[(0, &f.source_bytes[..4096])],
    );
    tear_file(&f.source, 0, 4096, 0x11, f.source_bytes.len() as u64);

    // Ordinary sibling-output job: in_place == false.
    let out = dir.join("game.patched.bin");
    let report = apply_with_options(&f.source, &f.patch, &out, &no_verify()).expect("apply");

    assert!(report.journal_recovered, "recovery must be reported either way");
    assert!(!report.in_place);
    assert_bytes_eq(&fs::read(&out).unwrap(), &f.expected_bytes, "output after recovery wrong");
    assert_absent(&journal_name(&f.source));

    let _ = fs::remove_dir_all(&dir);
}

/// No journal, no drama: recovery reports "nothing to do" and does not invent one.
#[test]
fn test_recover_without_journal_is_a_clean_noop() {
    let dir = temp_dir("ip_recover_nothing");
    let source = dir.join("clean.bin");
    let original = pattern(4096, 17);
    fs::write(&source, &original).unwrap();

    assert!(!recover_in_place(&source).expect("recover"));
    assert_bytes_eq(&fs::read(&source).unwrap(), &original, "no-op recovery modified the file");
    assert_absent(&journal_name(&source));

    let _ = fs::remove_dir_all(&dir);
}

/// A journal whose source is gone cannot be replayed, and must be named rather
/// than reported as a bare "No such file or directory".
#[test]
fn test_orphaned_journal_is_reported_as_such() {
    let dir = temp_dir("ip_orphan_journal");
    let source = dir.join("gone.bin");
    fs::write(&source, pattern(4096, 19)).unwrap();
    plant_journal(&source, 4096, &[(0, &[0u8; 64])]);

    fs::remove_file(&source).unwrap();

    let err = recover_in_place(&source).expect_err("a journal without its source cannot be replayed");
    match err {
        RomPatchError::JournalOrphaned { journal } => {
            assert!(
                journal.contains(rxdelta::IN_PLACE_JOURNAL_SUFFIX),
                "the message must name the journal: {journal}"
            );
        }
        other => panic!("expected JournalOrphaned, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
}

/// A journal that is itself corrupt must not be half-applied. rxdelta checks the
/// magic, and a mismatch keeps the journal on disk so a human can look at it —
/// rompatch must not delete it on the way out.
#[test]
fn test_corrupt_journal_is_rejected_and_kept() {
    let dir = temp_dir("ip_corrupt_journal");
    let source = dir.join("game.bin");
    let original = pattern(16 * 1024, 21);
    fs::write(&source, &original).unwrap();

    let journal = journal_name(&source);
    fs::write(&journal, b"NOT-A-JOURNAL AT ALL").unwrap();

    let err = recover_in_place(&source).expect_err("a bad journal must fail");
    assert!(
        matches!(err, RomPatchError::Xdelta(_)),
        "expected an xdelta/journal error, got {err:?}"
    );

    // The journal survives, and the file was not "recovered" into nonsense.
    assert!(
        journal.exists(),
        "a failed recovery must keep the journal for a retry"
    );
    assert_bytes_eq(&fs::read(&source).unwrap(), &original, "bad journal corrupted the file");

    // And an apply that runs into the same journal fails instead of patching a
    // file we cannot protect.
    let f = fixture(&dir, "game2", 16 * 1024, 22, "-PATCHED");
    let journal2 = journal_name(&f.source);
    fs::write(&journal2, b"NOT-A-JOURNAL EITHER").unwrap();
    let err = apply_with_options(&f.source, &f.patch, &f.source, &in_place())
        .expect_err("an unreadable journal must block an in-place apply");
    assert!(matches!(err, RomPatchError::Xdelta(_)), "got {err:?}");
    assert!(journal2.exists());

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Refusal half of the contract (Phase 3.4 behaviour, deliberately kept)
// ---------------------------------------------------------------------------

/// The batch variant, inverted per DESIGN.md: without `--in-place` an out==source
/// job must FAIL that job and leave its source byte-for-byte intact. It must not
/// take the rest of the batch down either.
#[test]
fn test_batch_refuses_in_place_without_opting_in_and_preserves_the_source() {
    let dir = temp_dir("ip_batch_refusal");
    let f = fixture(&dir, "game1", 512 * 1024, 23, "-PATCHED");
    let before = fs::read(&f.source).unwrap();

    let f2 = fixture(&dir, "game2", 512 * 1024, 24, "-OTHER");

    let jobs = vec![
        BatchJob::new(&f.source, &f.patch, &f.source), // illegal: output == source
        BatchJob::new(&f2.source, &f2.patch, dir.join("game2.patched.bin")),
    ];

    let report = rompatch::apply_batch(&jobs, &batch_opts(2, false)).expect("batch");

    assert_eq!(report.failed(), 1, "the illegal job must fail");
    assert_eq!(report.applied(), 1, "the legal job must still succeed");

    // The heart of the test: a refused job never truncates its source.
    assert_bytes_eq(&fs::read(&f.source).unwrap(), &before, "a refused in-place job modified its source");
    assert_eq!(fs::metadata(&f.source).unwrap().len(), 512 * 1024);
    assert_absent(&journal_name(&f.source));

    let err = report.results[0].error.as_ref().expect("error recorded");
    assert!(
        matches!(err, RomPatchError::SourceIsOutput { .. }),
        "expected SourceIsOutput, got {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// With `--in-place`, every job rewrites its own source. Two jobs must not share a
/// journal: each source keeps its own, next to itself.
#[test]
fn test_batch_in_place_patches_every_source() {
    let dir = temp_dir("ip_batch_in_place");
    let jobs: Vec<BatchJob> = (1..=4)
        .map(|i| {
            let f = fixture(&dir, &format!("game{i}"), 512 * 1024, i as u64, &format!("-{i}"));
            BatchJob::new(&f.source, &f.patch, &f.source)
        })
        .collect();

    let report = rompatch::apply_batch(&jobs, &batch_opts(4, true)).expect("in-place batch");

    assert_eq!(report.failed(), 0);
    assert_eq!(report.applied(), 4);

    for (i, job) in jobs.iter().enumerate() {
        let expected = dir.join(format!("game{}.expected", i + 1));
        assert_bytes_eq(
            &fs::read(&job.source).unwrap(),
            &fs::read(&expected).unwrap(),
            &format!("job {i} did not patch its own source"),
        );
        assert!(report.results[i].in_place, "job {} must be marked in place", i);
        assert_eq!(report.results[i].status, JobStatus::Applied);
        // No leftovers of either kind, for any job.
        assert_absent(&journal_name(&job.source));
        assert_absent(&staged_name(&job.source));
    }

    // Nothing stray in the directory.
    let stray: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".part") || n.ends_with(rxdelta::IN_PLACE_JOURNAL_SUFFIX))
        .collect();
    assert!(stray.is_empty(), "stray temp/journal files: {stray:?}");

    let _ = fs::remove_dir_all(&dir);
}

/// An in-place batch job that fails must leave its source alone, and must not
/// disturb the other jobs' sources.
#[test]
fn test_batch_in_place_failure_leaves_sources_intact() {
    let dir = temp_dir("ip_batch_failure_isolation");
    let good = fixture(&dir, "good", 512 * 1024, 25, "-GOOD");
    let bad = fixture(&dir, "bad", 512 * 1024, 26, "-BAD");
    let bad_before = fs::read(&bad.source).unwrap();

    // The bad job gets a patch that fails during decode.
    let (broken, _) = patch_that_fails_midstream();
    let broken_patch = dir.join("broken.xd3");
    fs::write(&broken_patch, &broken).unwrap();

    let jobs = vec![
        BatchJob::new(&good.source, &good.patch, &good.source),
        BatchJob::new(&bad.source, &broken_patch, &bad.source),
    ];

    let report = rompatch::apply_batch(&jobs, &batch_opts(2, true)).expect("batch");

    assert_eq!(report.applied(), 1);
    assert_eq!(report.failed(), 1);
    assert!(report.results[0].in_place);

    // The failure happened before any write: the source is exactly as it was.
    assert_bytes_eq(&fs::read(&bad.source).unwrap(), &bad_before, "failed in-place job touched its source");
    assert_absent(&journal_name(&bad.source));

    // And the good job still patched its own source correctly.
    assert_bytes_eq(
        &fs::read(&good.source).unwrap(),
        &fs::read(&good.expected).unwrap(),
        "good in-place job patched the wrong bytes",
    );

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn batch_opts(threads: usize, in_place: bool) -> BatchOptions {
    BatchOptions {
        apply: ApplyOptions {
            in_place,
            ..no_verify()
        },
        threads: Some(threads),
        show_progress: false,
        ..Default::default()
    }
}


