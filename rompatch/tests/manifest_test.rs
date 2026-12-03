//! Batch manifests + per-job hashes (Phase 4b).
//!
//! Batch v1 ran every job with ONE global `ApplyOptions`, which made two features
//! inert: idempotent skip (it can only fire when the target hash is known) and the
//! source guard `--in-place` depends on. Both are per-file facts, so they need a
//! per-file channel. That is `BatchJob::expect_before` / `expect_after`, filled by
//! `--manifest`.
//!
//! The property tests below are all about *scope*: a manifest hash must apply to
//! exactly its own job, must not leak to the others, and must be honoured for every
//! format — not just xdelta3. That last point is the reason `verify_ram_output()`
//! exists in lib.rs: before 4b, a manifest line for a `.bps` job promised
//! verification and silently delivered none.

mod vcdiff;

use std::fs;

use rompatch::{
    apply_batch, load_manifest, BatchJob, BatchOptions, BatchReport, JobStatus, ManifestEntry,
    RomPatchError,
};
use vcdiff::{assert_absent, assert_bytes_eq, fixture, journal_name, sha256_hex, staged_name, temp_dir};

fn base_opts(threads: usize) -> BatchOptions {
    BatchOptions {
        show_progress: false,
        threads: Some(threads),
        ..Default::default()
    }
}

/// A BPS job with real patch bytes, built through the library's own builder.
fn bps_job(dir: &std::path::Path, name: &str, size: usize, salt: u64) -> (BatchJob, Vec<u8>) {
    let source_bytes = vcdiff::pattern(size, salt);
    let mut target_bytes = source_bytes.clone();
    target_bytes[10] ^= 0xFF;
    target_bytes.extend_from_slice(b"-BPS-4B");

    let source = dir.join(format!("{name}.rom"));
    let patch = dir.join(format!("{name}.bps"));
    let output = dir.join(format!("{name}.patched.rom"));
    fs::write(&source, &source_bytes).unwrap();
    fs::write(
        &patch,
        rompatch::bps::create_bps_patch(&source_bytes, &target_bytes).expect("build BPS patch"),
    )
    .unwrap();

    (
        BatchJob::new(&source, &patch, &output),
        target_bytes,
    )
}

// ---------------------------------------------------------------------------
// The feature batch v1 could not have: real idempotent skip in a batch.
// ---------------------------------------------------------------------------

/// With a target hash in hand, an already-patched source is SKIPPED — writes
/// nothing, reports `Skipped`, and the batch is a no-op for that row.
///
/// This is the headline of 4b: batch v1 reported `applied` for the exact same
/// input because skip needed `expect_after`, which batch v1 had no way to express.
#[test]
fn test_manifest_hash_makes_batch_skip() {
    let dir = temp_dir("mf_skip");
    let f = fixture(&dir, "game", 512 * 1024, 1, "-PATCHED");

    // Warm-up: produce the patched file once, then batch it against the same patch.
    let patched = dir.join("game.patched.bin");
    rompatch::apply(&f.source, &f.patch, &patched).expect("warm-up apply");

    let mut jobs = vec![BatchJob::new(&patched, &f.patch, dir.join("again.bin"))
        .with_hashes(None, Some(sha256_hex(&f.expected)))];
    // A control job with no hash must still apply: the hash is per job, not global.
    let f2 = fixture(&dir, "game2", 512 * 1024, 2, "-OTHER");
    jobs.push(BatchJob::new(&f2.source, &f2.patch, dir.join("game2.patched.bin")));

    let report = apply_batch(&jobs, &base_opts(2)).expect("batch");

    assert_eq!(report.skipped(), 1, "hashed job must skip, not re-apply");
    assert_eq!(report.applied(), 1, "unhashed control job must still apply");
    assert_eq!(report.results[0].status, JobStatus::Skipped);
    assert_eq!(report.results[0].output_size, 0, "a skip publishes no bytes");
    assert_absent(&jobs[0].output);

    assert_eq!(report.results[1].status, JobStatus::Applied);
    assert_bytes_eq(
        &fs::read(&jobs[1].output).unwrap(),
        &fs::read(dir.join("game2.expected")).unwrap(),
        "control job output wrong",
    );

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Hashes are per job: the scope property
// ---------------------------------------------------------------------------

/// A per-job hash must affect only its own job. Half the batch gets the target
/// hash and skips; the other half has none and re-applies.
#[test]
fn test_per_job_hash_affects_only_its_own_job() {
    let dir = temp_dir("mf_scope");

    let mut jobs: Vec<BatchJob> = Vec::new();
    let mut expected_after: Vec<Option<String>> = Vec::new();
    for i in 0..4usize {
        let f = fixture(&dir, &format!("game{i}"), 256 * 1024, i as u64 + 10, "-HASHED");
        // Patch every source first, so every job starts from the patched content.
        let out = dir.join(format!("game{i}.patched.bin"));
        rompatch::apply(&f.source, &f.patch, &out).expect("warm-up apply");

        let hash = if i % 2 == 0 {
            Some(sha256_hex(&f.expected))
        } else {
            None
        };
        expected_after.push(hash.clone());
        jobs.push(BatchJob::new(&out, &f.patch, dir.join(format!("game{i}.again.bin"))).with_hashes(None, hash));
    }

    let report = apply_batch(&jobs, &base_opts(4)).expect("batch");

    assert_eq!(report.skipped(), 2, "exactly the hashed jobs skip");
    assert_eq!(report.applied(), 2, "exactly the unhashed jobs apply");
    assert_eq!(report.failed(), 0);
    for (i, result) in report.results.iter().enumerate() {
        let want = if i % 2 == 0 {
            JobStatus::Skipped
        } else {
            JobStatus::Applied
        };
        assert_eq!(result.status, want, "job {i} status (hash scope leaked?)");
        assert_eq!(result.index, i);
    }
    // Skips wrote nothing; applies wrote their output.
    assert_absent(&dir.join("game0.again.bin"));
    assert_absent(&dir.join("game2.again.bin"));
    assert!(dir.join("game1.again.bin").exists());
    assert!(dir.join("game3.again.bin").exists());

    let _ = fs::remove_dir_all(&dir);
}

/// A per-job hash wins over a global one. WHY it matters: the CLI passes global
/// defaults from `ApplyOptions::default()`; a manifest line's own hash must not be
/// shadowed by whatever the batch-wide defaults carry.
#[test]
fn test_per_job_hash_wins_over_the_global_default() {
    let dir = temp_dir("mf_precedence");
    let f = fixture(&dir, "game", 256 * 1024, 20, "-PATCHED");
    let patched = dir.join("game.patched.bin");
    rompatch::apply(&f.source, &f.patch, &patched).expect("warm-up apply");

    // Global says "the hash of a file this job has nothing to do with".
    let global = sha256_hex(&f.source);
    let opts = BatchOptions {
        apply: rompatch::ApplyOptions {
            expect_after: Some(global),
            ..Default::default()
        },
        threads: Some(1),
        show_progress: false,
        ..Default::default()
    };

    let jobs = vec![BatchJob::new(&patched, &f.patch, dir.join("out.bin"))
        .with_hashes(None, Some(sha256_hex(&f.expected)))];

    let report = apply_batch(&jobs, &opts).expect("batch");
    assert_eq!(
        report.skipped(),
        1,
        "the job's own hash must win, so the job skips (global fallback used?)"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Verification for EVERY format (the point of verify_ram_output)
// ---------------------------------------------------------------------------

/// A BPS job with a target hash is VERIFIED, not silently unverified.
///
/// Before 4b the hash was stored and then ignored on the BPS/IPS paths, so this
/// test fails against the old code. It asserts: correct output, `source_verified`
/// reported from the source check, and no skip for a RAM-built format (the
/// documented 4b semantics: for BPS/IPS a hash means "verify", not "skip").
#[test]
fn test_bps_manifest_hashes_verify_without_skipping() {
    let dir = temp_dir("mf_bps_verify");
    let (mut job, target_bytes) = bps_job(&dir, "ff6", 200 * 1024, 31);
    job.expect_before = Some(sha256_hex(&dir.join("ff6.rom")));
    job.expect_after = Some(sha256_hex_bytes(&target_bytes));

    let report = apply_batch(&[job.clone()], &base_opts(1)).expect("batch");

    assert_eq!(report.applied(), 1, "BPS jobs apply (they cannot skip)");
    assert_eq!(report.skipped(), 0, "documented 4b semantics: no skip for RAM formats");
    assert_eq!(report.results[0].status, JobStatus::Applied);
    assert!(
        report.results[0].source_verified,
        "a manifest BEFORE hash must be reported as a real verification"
    );
    assert_bytes_eq(&fs::read(&job.output).unwrap(), &target_bytes, "BPS output wrong");

    let _ = fs::remove_dir_all(&dir);
}

/// THE dangerous shape: a decodable BPS patch whose target hash is impossible.
/// The candidate bytes are hashed **before** publishing, so nothing reaches disk
/// and an existing output at that name survives.
#[test]
fn test_bps_expect_after_mismatch_leaves_no_output() {
    let dir = temp_dir("mf_bps_after_mismatch");
    let (mut job, _) = bps_job(&dir, "ff6", 200 * 1024, 33);
    // There IS a previous good output at the destination. A failed job must not
    // touch it, and must not create a new file.
    fs::write(&job.output, b"a good ROM that must survive").unwrap();

    job.expect_after = Some("ab".repeat(32)); // a valid 64-hex hash of nothing real
    // The decoy output is the point of this test, and the collision guard
    // would refuse the job for its sake alone. Grant overwrite so the job
    // runs into the hash check it exists to exercise — which also makes the
    // assertion below STRONGER: even with overwrite granted, a failed job
    // must not touch the pre-existing file.
    let mut opts = base_opts(1);
    opts.apply.allow_overwrite = true;
    let report = apply_batch(&[job.clone()], &opts).expect("batch");

    assert_eq!(report.failed(), 1);
    let err = report.results[0].error.as_ref().expect("error recorded");
    match err {
        RomPatchError::HashMismatch {
            phase,
            expected,
            actual,
        } => {
            assert_eq!(phase, &"output", "the output hash is the one that failed: {phase}");
            assert_eq!(expected, &"ab".repeat(32));
            assert_eq!(actual.len(), 64, "the message must carry the real digest");
        }
        other => panic!("expected HashMismatch, got {other:?}"),
    }

    // Nothing published, nothing staged, and the pre-existing file is untouched.
    assert_absent(&staged_name(&job.output));
    assert_bytes_eq(
        &fs::read(&job.output).unwrap(),
        b"a good ROM that must survive",
        "a failed job modified an existing output",
    );

    let _ = fs::remove_dir_all(&dir);
}

/// A manifest source hash that does not match must stop the job **before** the
/// source is opened for writing — the guarantee `--in-place` rests on.
#[test]
fn test_bps_expect_before_mismatch_leaves_source_untouched() {
    let dir = temp_dir("mf_bps_before_mismatch");
    let (mut job, _) = bps_job(&dir, "ff6", 200 * 1024, 35);
    let source = job.source.clone();
    let before = fs::read(&source).unwrap();

    job.expect_before = Some("cd".repeat(32));
    let output = job.output.clone();
    let report = apply_batch(&[job], &base_opts(1)).expect("batch");

    assert_eq!(report.failed(), 1);
    let err = report.results[0].error.as_ref().expect("error recorded");
    assert!(
        matches!(err, RomPatchError::HashMismatch { phase, .. } if *phase == "source"),
        "expected a source-phase mismatch, got {err}"
    );
    assert_bytes_eq(&fs::read(&source).unwrap(), &before, "source touched by a hashed-out job");
    assert_absent(&output);
    assert_absent(&staged_name(&source));

    let _ = fs::remove_dir_all(&dir);
}

/// The xdelta3 twin: source hash wrong → job fails, source intact, no journal.
///
/// The error TYPE differs per format, deliberately: xdelta3 already had a SHA-256
/// API and reports through `XdeltaError::FileChecksumMismatch` (with the file name
/// attached), while `RomPatchError::HashMismatch` is the new 4b variant that covers
/// the formats which had no hash check at all. Both are "source hash mismatch" and
/// both fire before any write; this test pins that contract for the xdelta path.
#[test]
fn test_xdelta3_expect_before_mismatch_leaves_source_untouched() {
    let dir = temp_dir("mf_xd3_before_mismatch");
    let f = fixture(&dir, "game", 256 * 1024, 37, "-PATCHED");
    let source = f.source.clone();
    let before = fs::read(&source).unwrap();

    let job = BatchJob::new(&f.source, &f.patch, dir.join("out.bin"))
        .with_hashes(Some("ef".repeat(32)), None);

    let report = apply_batch(&[job], &base_opts(1)).expect("batch");
    assert_eq!(report.failed(), 1);
    let err = report.results[0].error.as_ref().expect("error recorded");
    let msg = err.to_string().to_ascii_lowercase();
    assert!(msg.contains("hash"), "must be a hash failure, got: {msg}");
    assert!(msg.contains("source"), "must name the source phase: {msg}");
    assert!(!report.results[0].source_verified, "a failed guard is not a verification");
    assert_bytes_eq(&fs::read(&source).unwrap(), &before, "source must be untouched");
    assert_absent(&journal_name(&source));

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// --in-place + manifest: the guarded case (DESIGN §Phase 4a's warning, retired)
// ---------------------------------------------------------------------------

/// With a manifest BEFORE hash, an in-place batch is no longer the "unguarded"
/// case the CLI warns about: every job is verified *and* rewritten in place.
#[test]
fn test_per_job_hash_makes_in_place_batch_guarded() {
    let dir = temp_dir("mf_in_place_guarded");
    let mut jobs = Vec::new();
    let mut expected = Vec::new();
    for i in 0..3usize {
        let f = fixture(&dir, &format!("game{i}"), 256 * 1024, i as u64 + 40, "-INPLACE");
        jobs.push(
            BatchJob::new(&f.source, &f.patch, &f.source).with_hashes(
                Some(sha256_hex(&f.source)),
                Some(sha256_hex(&f.expected)),
            ),
        );
        expected.push(f.expected_bytes.clone());
    }

    let opts = BatchOptions {
        apply: rompatch::ApplyOptions {
            in_place: true,
            ..Default::default()
        },
        threads: Some(3),
        show_progress: false,
        ..Default::default()
    };

    let report = apply_batch(&jobs, &opts).expect("in-place batch");
    assert_eq!(report.failed(), 0);
    assert_eq!(report.applied(), 3);
    for (i, job) in jobs.iter().enumerate() {
        assert!(report.results[i].in_place, "job {i} must be marked in place");
        assert!(
            report.results[i].source_verified,
            "job {i}: the manifest source hash must be reported as a real guard"
        );
        assert_bytes_eq(&fs::read(&job.source).unwrap(), &expected[i], "in-place source {i} wrong");
        assert_absent(&journal_name(&job.source));
    }

    let stray: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".part") || n.ends_with(rxdelta::IN_PLACE_JOURNAL_SUFFIX))
        .collect();
    assert!(stray.is_empty(), "stray temp/journal files: {stray:?}");

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// The manifest file itself, end to end
// ---------------------------------------------------------------------------

/// Load a manifest from disk (quoted Redump-style names, comments, relative
/// paths, hash columns) and run it as a real batch.
#[test]
fn test_manifest_end_to_end_load_and_run() {
    let dir = temp_dir("mf_end_to_end");
    fs::create_dir_all(dir.join("lists")).unwrap();

    let f1 = fixture(&dir, "Final Fantasy VI (USA)", 256 * 1024, 51, "-FF6");
    let f2 = fixture(&dir, "game2", 256 * 1024, 52, "-G2");

    let list = dir.join("lists/run.txt");
    fs::write(
        &list,
        format!(
            "# generated by a script, hand-editable\n\n\"{}\" \"{}\" {}\n\n{} {} - {}\n",
            "../Final Fantasy VI (USA).bin",
            "../Final Fantasy VI (USA).xd3",
            sha256_hex(&f1.expected),
            "../game2.bin",
            "../game2.xd3",
            sha256_hex(&f2.source),
        ),
    )
    .unwrap();

    let entries = load_manifest(&list).expect("manifest must load");
    assert_eq!(entries.len(), 2, "comment and blank lines must not become jobs");

    // Relative paths resolved against the manifest's own directory.
    assert_eq!(entries[0].source, dir.join("Final Fantasy VI (USA).bin"));
    assert_eq!(entries[1].source, dir.join("game2.bin"));
    assert_eq!(
        entries[0].expect_after.as_deref(),
        Some(sha256_hex(&f1.expected).as_str())
    );
    assert!(entries[0].expect_before.is_none());
    assert_eq!(
        entries[1].expect_before.as_deref(),
        Some(sha256_hex(&f2.source).as_str()),
        "'-' must be a placeholder, not a hash"
    );

    let jobs: Vec<BatchJob> = entries
        .iter()
        .map(|e: &ManifestEntry| {
            BatchJob::new(&e.source, &e.patch, dir.join(format!("{}.patched.bin", e.label())))
                .with_hashes(e.expect_before.clone(), e.expect_after.clone())
        })
        .collect();

    let report: BatchReport = apply_batch(&jobs, &base_opts(2)).expect("batch");
    assert_eq!(report.applied(), 2);
    assert_eq!(report.failed(), 0, "a hashed run must not fail: {:?}", report.results.iter().map(|r| r.error.as_ref().map(|e| e.to_string())).collect::<Vec<_>>());
    assert_bytes_eq(
        &fs::read(&jobs[0].output).unwrap(),
        &f1.expected_bytes,
        "quoted-name job output wrong",
    );
    assert_bytes_eq(&fs::read(&jobs[1].output).unwrap(), &f2.expected_bytes, "job 2 output wrong");

    let _ = fs::remove_dir_all(&dir);
}

/// A manifest naming a file that does not exist fails **that job**, with an I/O
/// error, and must not take the run down or leave anything behind.
#[test]
fn test_missing_file_fails_its_own_job_only() {
    let dir = temp_dir("mf_missing_file");
    let f = fixture(&dir, "good", 256 * 1024, 61, "-GOOD");

    let opts = base_opts(2);
    let jobs = vec![
        BatchJob::new(&f.source, &f.patch, dir.join("good.patched.bin")),
        BatchJob::new(dir.join("ghost.bin"), &f.patch, dir.join("ghost.patched.bin")),
    ];
    let report = apply_batch(&jobs, &opts).expect("batch-level run must succeed");

    assert_eq!(report.applied(), 1);
    assert_eq!(report.failed(), 1);
    // Format detection happens first, so a ghost source reports the patch's format
    // and an I/O failure. What matters is the isolation, not which line failed.
    let err = report.results[1].error.as_ref().expect("error recorded");
    assert!(
        matches!(err, RomPatchError::Io(..)),
        "expected an I/O failure for the ghost job, got {err}"
    );
    assert!(
        err.to_string().contains("ghost.bin"),
        "the message must name the missing file: {err}"
    );
    assert_absent(&dir.join("ghost.patched.bin"));
    assert_bytes_eq(
        &fs::read(dir.join("good.patched.bin")).unwrap(),
        &f.expected_bytes,
        "the good job must be unaffected",
    );

    let _ = fs::remove_dir_all(&dir);
}

/// SHA-256 of an in-memory buffer, matching `sha256_hex`'s file version.
fn sha256_hex_bytes(bytes: &[u8]) -> String {
    use rxdelta::checksum::Checksum;
    let mut h = rxdelta::Sha256::new();
    h.update(bytes);
    rxdelta::encode_hex(&h.digest())
}

const _: fn(&std::path::PathBuf) = |_| {};
