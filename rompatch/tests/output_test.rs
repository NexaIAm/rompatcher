//! Output-safety regression tests (Phase 3 hardening).
//!
//! Every test here exists because the 0.1.0 binary actually failed it. The four
//! defects were found by probing the built CLI, not by reading the code:
//!
//! 1. Idempotent skip created a **0-byte output file**: `File::create(out)` ran
//!    before rxdelta decided to write nothing. The CLI printed a green ✓, a full
//!    progress bar and "Output size: 0 bytes", and left behind a file whose
//!    SHA-256 was `e3b0c4…b855` (the digest of nothing).
//! 2. `-o` pointing at the **source** truncated the input before it was read:
//!    a 16 384-byte ROM became 0 bytes, with an error message blaming the patch
//!    file ("source segment out of range") instead of us.
//! 3. A mid-stream failure left a **half-written ROM** (4096 bytes proven written)
//!    under the final, plausible-looking name.
//! 4. `--no-verify` was rejected by clap ("a value is required for '--no-verify'")
//!    because a bare `Arg` defaults to `ArgAction::Set` in clap 4 — CLI-side,
//!    covered by `test_no_verify_flag_is_accepted`.

mod vcdiff;

use std::fs;
use std::path::Path;

use rompatch::{apply_with_options, ApplyOptions, RomPatchError};
use vcdiff::{
    assert_absent, assert_bytes_eq, fixture, journal_name, patch_that_fails_midstream, sha256_hex,
    staged_name, temp_dir,
};

/// Options for tests that must not hash anything and must never take the
/// in-place path — the default "write me a separate output" job.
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

/// Defect 1: idempotent skip must not create an output file at all.
#[test]
fn test_skip_creates_no_output_file() {
    let dir = temp_dir("out_skip_no_file");
    let f = fixture(&dir, "game", 64 * 1024, 1, "-PATCHED");

    // First apply produces the patched ROM...
    let out = dir.join("game.patched.bin");
    apply_with_options(&f.source, &f.patch, &out, &no_verify()).expect("first apply");
    assert_eq!(fs::read(&out).unwrap(), f.expected_bytes);

    // ...then re-running the same patch on the already-patched result skips.
    let second = dir.join("should_not_exist.bin");
    let opts = ApplyOptions {
        expect_after: Some(sha256_hex(&f.expected)),
        ..ApplyOptions::default()
    };
    let report = apply_with_options(&out, &f.patch, &second, &opts).expect("skip must succeed");

    assert!(report.skipped, "expected the apply to be skipped");
    assert_eq!(report.output_size, 0);
    assert_absent(&second, );
    assert_absent(&staged_name(&second));

    // The already-patched ROM must be untouched.
    assert_eq!(fs::read(&out).unwrap(), f.expected_bytes);

    let _ = fs::remove_dir_all(&dir);
}

/// The staged-write guarantee: if the destination already holds a good ROM and
/// this run skips or fails, that file must survive byte-for-byte.
#[test]
fn test_failed_run_does_not_clobber_existing_output() {
    let dir = temp_dir("out_no_clobber");
    let f = fixture(&dir, "game", 64 * 1024, 2, "-PATCHED");

    let out = dir.join("precious.bin");
    let precious = b"a verified ROM that must never be truncated".to_vec();
    fs::write(&out, &precious).unwrap();

    // This job fails mid-stream. In 0.1.0, `File::create(out)` truncated
    // `precious.bin` to 0 bytes before the failure was even detected.
    let (bad_patch, _) = patch_that_fails_midstream();
    let bad = dir.join("bad.xd3");
    fs::write(&bad, &bad_patch).unwrap();

    // Grant overwrite so the job runs into the mid-stream failure it exists
    // to exercise (the collision guard would otherwise refuse for the decoy's
    // sake). That makes the assertion below stronger: even with overwrite
    // granted, a FAILED run must not touch the pre-existing file.
    let opts = ApplyOptions {
        allow_overwrite: true,
        ..no_verify()
    };
    let err = apply_with_options(&f.source, &bad, &out, &opts)
        .expect_err("mid-stream failure must be reported");
    assert!(
        matches!(err, RomPatchError::Xdelta(_)),
        "expected an xdelta error, got {err:?}"
    );

    assert_eq!(fs::read(&out).unwrap(), precious, "existing output was clobbered");
    assert_absent(&staged_name(&out));

    let _ = fs::remove_dir_all(&dir);
}

/// Defect 2, still true in Phase 4a: a job that writes onto its own source
/// **without `--in-place`** must be refused rather than attempted.
///
/// This test is the other half of `test_in_place_apply_is_journalled_and_correct`:
/// together they are the "refuse rather than corrupt" contract. The refusal is not
/// the old 0.1.0 blanket ban — it is now specifically "you did not opt in".
#[test]
fn test_output_same_as_source_is_refused() {
    let dir = temp_dir("out_same_file");
    let f = fixture(&dir, "game", 64 * 1024, 3, "-PATCHED");

    let before = fs::read(&f.source).unwrap();

    let err = apply_with_options(&f.source, &f.patch, &f.source, &no_verify())
        .expect_err("out == source without in_place must be refused");

    match err {
        RomPatchError::SourceIsOutput { .. } => {}
        other => panic!("expected SourceIsOutput, got {other:?}"),
    }

    // The whole point, unchanged since Phase 3.4: a refused job leaves the input
    // ROM byte-for-byte intact.
    assert_bytes_eq(&fs::read(&f.source).unwrap(), &before, "source was truncated");
    assert_absent(&staged_name(&f.source));
    // ...and it did not start an in-place write either, so there is no journal.
    assert_absent(&journal_name(&f.source));

    // Different spellings of the same path are the same file (inode comparison,
    // not string comparison).
    let dotted = Path::new("./").join(f.source.file_name().unwrap());
    let dotted = dir.join(dotted);
    assert!(matches!(
        apply_with_options(&f.source, &f.patch, &dotted, &no_verify()),
        Err(RomPatchError::SourceIsOutput { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

/// The Unix case a plain string comparison misses: two names, one inode.
///
/// Phase 4a inverts *which* answer is correct here. An explicit
/// `out == hard-linked alias` is still a different path from the caller's point of
/// view, so it stays refused unless the caller opts into in-place... and once they
/// do, the journalled xdelta3 path rewrites the shared inode, so **both names see
/// the patched bytes** — which a staged rename could never do.
#[test]
fn test_hardlinked_output_is_refused_without_in_place() {
    let dir = temp_dir("out_hardlink");
    let f = fixture(&dir, "game", 64 * 1024, 4, "-PATCHED");

    let link = dir.join("game_link.bin");
    if fs::hard_link(&f.source, &link).is_err() {
        // Filesystem without hard links (some CI containers / 9p mounts).
        eprintln!("skipping: hard_link not supported here");
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let err = apply_with_options(&f.source, &f.patch, &link, &no_verify())
        .expect_err("hard-linked output without in_place must be refused");
    assert!(
        matches!(err, RomPatchError::SourceIsOutput { .. }),
        "expected SourceIsOutput, got {err:?}"
    );
    assert_eq!(fs::metadata(&f.source).unwrap().len(), 64 * 1024);

    let _ = fs::remove_dir_all(&dir);
}

/// The inverted half of that test: with `in_place: true`, an xdelta3 in-place apply
/// keeps the inode, so every hard link to the source sees the patched ROM.
///
/// WHY this matters for a ROM collection: reflink/dedup copies and hard-linked
/// backups are common (igir, RomM, backup scripts all create them). The journalled
/// write-back updates the shared inode; the staged rename used by BPS/IPS does not
/// (see `test_in_place_rename_replaces_the_inode_for_ram_formats`).
#[test]
fn test_in_place_hardlink_sees_patched_bytes() {
    let dir = temp_dir("out_hardlink_in_place");
    let f = fixture(&dir, "game", 256 * 1024, 12, "-PATCHED");

    let link = dir.join("game_link.bin");
    if fs::hard_link(&f.source, &link).is_err() {
        eprintln!("skipping: hard_link not supported here");
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let opts = ApplyOptions {
        in_place: true,
        ..no_verify()
    };
    // Output == the hard-linked alias, source == the original name: same inode,
    // so apply_inner classifies this as an in-place job.
    let report = apply_with_options(&f.source, &f.patch, &link, &opts).expect("in-place apply");
    assert!(report.in_place, "job should be reported as in-place");

    // Both names must now hold the patched content, because there is only one
    // inode and it was rewritten in place.
    assert_bytes_eq(&fs::read(&f.source).unwrap(), &f.expected_bytes, "source name not patched");
    assert_bytes_eq(&fs::read(&link).unwrap(), &f.expected_bytes, "hard link not patched");

    // Same inode after the apply, i.e. no rename happened under the hood.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let a = fs::metadata(&f.source).unwrap();
        let b = fs::metadata(&link).unwrap();
        assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()), "inode was replaced");
        assert_eq!(a.nlink(), 2, "the hard link should still be a hard link");
    }

    // A completed in-place write consumes its journal.
    assert_absent(&journal_name(&f.source));

    let _ = fs::remove_dir_all(&dir);
}

/// BPS `--in-place` must work and must keep the source's permission bits.
///
/// WHY the mode assertion exists: the staged write creates a fresh temp file, and
/// a new file gets the process umask. A 0644 ROM renamed through that path would
/// come back as 0644 by luck or 0022-something by accident; either way, silently.
#[test]
#[cfg(unix)]
fn test_bps_in_place_applies_and_keeps_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("out_bps_in_place");

    let source_bytes: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let mut target_bytes = source_bytes.clone();
    target_bytes[100] = 0xFF;
    target_bytes[2000] = 0x42;
    target_bytes.extend_from_slice(b"-BPS-IN-PLACE");

    let source_file = dir.join("game.rom");
    fs::write(&source_file, &source_bytes).unwrap();
    fs::set_permissions(&source_file, fs::Permissions::from_mode(0o640)).unwrap();

    // Built through the library's own BPS builder rather than `flips` directly:
    // less surface for the test crate to keep in sync with our dependency list.
    let patch_path = dir.join("update.bps");
    let patch = rompatch::bps::create_bps_patch(&source_bytes, &target_bytes).expect("build BPS patch");
    fs::write(&patch_path, &patch).unwrap();

    let opts = ApplyOptions {
        in_place: true,
        ..no_verify()
    };
    let report = apply_with_options(&source_file, &patch_path, &source_file, &opts)
        .expect("BPS in-place apply");

    assert_eq!(report.format, rompatch::PatchFormat::Bps);
    assert!(report.in_place, "report must say the source was rewritten");
    assert_bytes_eq(&fs::read(&source_file).unwrap(), &target_bytes, "BPS in-place apply wrong");

    // Mode survives the rename.
    let mode = fs::metadata(&source_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "in-place rename changed the source's permission bits");

    // BPS in-place is a rename, so there is no journal and no staged temp left.
    assert_absent(&journal_name(&source_file));
    assert_absent(&staged_name(&source_file));

    let _ = fs::remove_dir_all(&dir);
}

/// The caveat documented in code ON PURPOSE: the RAM formats' in-place is
/// a rename, which **replaces the inode**. A hard link keeps the old content.
///
/// This test asserts the *limitation* on purpose. If someone later "fixes" it by
/// switching BPS/IPS to a write-back path, this test is what forces them to say so
/// in the docs and the CLI help too.
#[test]
fn test_in_place_rename_replaces_the_inode_for_ram_formats() {
    let dir = temp_dir("out_ram_in_place_inode");

    let source_bytes: Vec<u8> = (0..2048).map(|i| (i % 251) as u8).collect();
    let mut target_bytes = source_bytes.clone();
    target_bytes[7] = 0xEE;

    let source_file = dir.join("game.rom");
    fs::write(&source_file, &source_bytes).unwrap();

    let link = dir.join("game_link.rom");
    if fs::hard_link(&source_file, &link).is_err() {
        eprintln!("skipping: hard_link not supported here");
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let patch_path = dir.join("update.ips");
    let patch = rompatch::create_ips(&source_bytes, &target_bytes).expect("create IPS patch");
    fs::write(&patch_path, &patch).unwrap();

    let opts = ApplyOptions {
        in_place: true,
        ..no_verify()
    };
    let report = apply_with_options(&source_file, &patch_path, &source_file, &opts)
        .expect("IPS in-place apply");
    assert!(report.in_place);

    assert_bytes_eq(&fs::read(&source_file).unwrap(), &target_bytes, "source should be patched");
    assert_bytes_eq(
        &fs::read(&link).unwrap(),
        &source_bytes,
        "staged rename must NOT have changed the other hard link (documented caveat)",
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let before_ino = fs::metadata(&link).unwrap().ino();
        let after_ino = fs::metadata(&source_file).unwrap().ino();
        assert_ne!(before_ino, after_ino, "a rename should have installed a new inode");
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Defect 3: bytes written before a failure must not survive as an output.
#[test]
fn test_partial_output_is_removed_on_midstream_failure() {
    let dir = temp_dir("out_partial_removed");
    let f = fixture(&dir, "game", 64 * 1024, 5, "-PATCHED");

    // The fixture proves 4096 bytes reach the writer before the error surfaces;
    // without staging those bytes used to be published as `game.patched.bin`.
    let (bad_patch, bytes_written) = patch_that_fails_midstream();
    let bad = dir.join("bad.xd3");
    fs::write(&bad, &bad_patch).unwrap();

    let out = dir.join("game.patched.bin");
    let err = apply_with_options(&f.source, &bad, &out, &no_verify())
        .expect_err("corrupted window must fail the job");

    match err {
        RomPatchError::Xdelta(_) => {}
        other => panic!("expected an xdelta error, got {other:?}"),
    }

    assert!(bytes_written > 0, "fixture must write bytes before failing");
    assert_absent(&out, );
    assert_absent(&staged_name(&out));

    // Nothing stray in the directory: only the inputs we created.
    let stray: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".part"))
        .collect();
    assert!(stray.is_empty(), "leftover .part files: {stray:?}");

    let _ = fs::remove_dir_all(&dir);
}

/// A patch we cannot even recognise must not create an output either.
#[test]
fn test_unsupported_format_creates_no_output() {
    let dir = temp_dir("out_unsupported");
    let notes = dir.join("notes.txt");
    fs::write(&notes, b"just a readme, not a patch\n").unwrap();

    let source = dir.join("game.bin");
    fs::write(&source, b"rom bytes").unwrap();

    let out = dir.join("game.patched.bin");
    let err = apply_with_options(&source, &notes, &out, &no_verify())
        .expect_err("unrecognized format must fail");
    assert!(matches!(err, RomPatchError::UnsupportedFormat), "got {err:?}");

    assert_absent(&out);
    assert_absent(&staged_name(&out));

    let _ = fs::remove_dir_all(&dir);
}

/// Reported sizes must be the bytes actually published, not what we hoped for.
#[test]
fn test_reported_size_matches_file_on_disk() {
    let dir = temp_dir("out_truthful_size");
    let f = fixture(&dir, "game", 128 * 1024, 6, "-PATCHED");

    let out = dir.join("game.patched.bin");
    let report = apply_with_options(&f.source, &f.patch, &out, &no_verify()).expect("apply");

    let on_disk = fs::metadata(&out).unwrap().len();
    assert_eq!(
        report.output_size, on_disk,
        "report.output_size must equal the published file size"
    );
    assert_eq!(on_disk, f.expected_bytes.len() as u64);

    let _ = fs::remove_dir_all(&dir);
}

/// `--no-verify` must be a real switch. In 0.1.0 clap rejected it outright:
/// "a value is required for '--no-verify <no_verify>' but none was supplied".
/// The library-side half of that fix is that `verify: false` skips hashing.
#[test]
fn test_no_verify_skips_hash_checking() {
    let dir = temp_dir("out_no_verify");
    let f = fixture(&dir, "game", 64 * 1024, 7, "-PATCHED");

    // With verification off, a deliberately wrong expected hash must be ignored.
    let out = dir.join("game.patched.bin");
    let opts = ApplyOptions {
        verify: false,
        idempotent_skip: false,
        expect_after: Some("deadbeef".to_string()),
        ..ApplyOptions::default()
    };
    let report = apply_with_options(&f.source, &f.patch, &out, &opts).expect("no-verify apply");
    assert!(!report.source_verified, "verify:false must not claim verification");
    assert_bytes_eq(&fs::read(&out).unwrap(), &f.expected_bytes, "no-verify apply wrong");

    // And with verification on, an impossible output hash must be rejected...
    let out2 = dir.join("game2.patched.bin");
    let opts2 = ApplyOptions {
        verify: true,
        expect_after: Some(sha256_hex(&f.source)), // source hash, not target hash
        ..ApplyOptions::default()
    };
    let err = apply_with_options(&f.source, &f.patch, &out2, &opts2)
        .expect_err("wrong --expect-after must be caught");
    assert!(matches!(err, RomPatchError::Xdelta(_)), "got {err:?}");
    assert_absent(&out2);

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 2026-12-03 audit, defect: a successful apply silently replaced a pre-existing
// output. The collision policy is now refuse-unless-opted-in, and the refusal
// is inert (no bytes written, no staging file left, target untouched).
// ---------------------------------------------------------------------------

#[test]
fn test_existing_output_is_refused_and_left_untouched() {
    let dir = temp_dir("collision_refused");
    let f = fixture(&dir, "game", 64 * 1024, 7, "-REFUSED");

    let out = dir.join("out.bin");
    fs::write(&out, b"DECOY: pre-existing, precious bytes").unwrap();

    let err = apply_with_options(&f.source, &f.patch, &out, &no_verify())
        .expect_err("a pre-existing output must refuse the job");
    assert!(matches!(err, RomPatchError::ExistingOutput { .. }), "got {err:?}");

    // The refusal is inert: the decoy survives untouched, no staging file left.
    assert_eq!(fs::read(&out).unwrap(), b"DECOY: pre-existing, precious bytes");
    assert_absent(&staged_name(&out));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_overwrite_opt_in_replaces_existing() {
    let dir = temp_dir("collision_overwrite");
    let f = fixture(&dir, "game", 64 * 1024, 8, "-OVERWRITTEN");

    let out = dir.join("out.bin");
    fs::write(&out, b"DECOY").unwrap();

    let opts = ApplyOptions {
        allow_overwrite: true,
        ..no_verify()
    };
    let report = apply_with_options(&f.source, &f.patch, &out, &opts)
        .expect("opted-in overwrite must apply");
    assert!(!report.skipped);
    assert_bytes_eq(&fs::read(&out).unwrap(), &f.expected_bytes, "overwritten output");

    let _ = fs::remove_dir_all(&dir);
}

/// `--in-place` writes over the source, which exists by definition; the
/// collision guard must never refuse it.
#[test]
fn test_in_place_is_exempt_from_the_collision_guard() {
    let dir = temp_dir("collision_in_place_exempt");
    let f = fixture(&dir, "game", 64 * 1024, 9, "-INPLACE");

    let opts = ApplyOptions {
        in_place: true,
        ..no_verify()
    };
    let report = apply_with_options(&f.source, &f.patch, &f.source, &opts)
        .expect("in-place apply must not be refused as a collision");
    assert!(report.in_place);
    assert_bytes_eq(&fs::read(&f.source).unwrap(), &f.expected_bytes, "in-place output");

    let _ = fs::remove_dir_all(&dir);
}
