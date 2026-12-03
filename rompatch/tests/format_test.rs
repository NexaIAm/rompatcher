//! `--format <fmt>` (forced format) tests — Phase 4d.
//!
//! THE CONTRACT THESE PROTECT (the locked 4d flag decisions, DESIGN.md §11 2026-11-18:
//!   * magic is ALWAYS read, even when the format is forced;
//!   * a forced format is honoured when the magic agrees, and when the magic is silent;
//!   * a forced format that CONTRADICTS the magic is refused, naming both formats;
//!   * a refusal is inert — no output, source untouched, journal untouched.
//!
//! THE FINDING THIS SUITE PRODUCED (DESIGN.md §Phase 4d, 2026-11-18): every engine
//! rompatch ships demands its magic at offset 0 — Flips parses `BPS1`/`PATCH`, rxdelta
//! validates `D6 C3 C4`. So a patch whose magic is stripped is **undecodable**, and
//! `--format` cannot change that: it lifts the *detection* gate, not the *codec*
//! requirement. `test_forced_format_on_a_magic_stripped_patch_reports_the_engine`
//! asserts exactly that, which is why `detect_format`'s recognised set already covers
//! everything our engines can read, and `--format`'s real job is **declaration +
//! cross-check** (a script states what it is patching with, and a wrong file is
//! refused with both names in the message).
//!
//! Every byte comparison goes through `vcdiff::assert_bytes_eq` / `assert_bytes_ne`.
//! Never Debug-print a buffer (DESIGN token rule).

mod vcdiff;

use std::fs;
use std::path::{Path, PathBuf};

use rompatch::{
    resolve_format, ApplyOptions, PatchFormat, RomPatchError, apply_with_options, create,
    detect_format,
};
use vcdiff::{assert_absent, assert_bytes_eq, pattern, temp_dir};

fn forced(f: PatchFormat) -> ApplyOptions {
    ApplyOptions {
        verify: false,
        idempotent_skip: false,
        expect_before: None,
        expect_after: None,
        in_place: false,
        force_format: Some(f),
        allow_overwrite: false,
    }
}

/// (source, target) pair: two byte edits, same length.
fn pair(len: usize, salt: u64) -> (Vec<u8>, Vec<u8>) {
    let s = pattern(len, salt);
    let mut t = s.clone();
    t[len / 8] ^= 0xFF;
    t[len / 2] ^= 0x42;
    (s, t)
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, bytes).unwrap();
    p
}

/// A copy of `patch` with its first four bytes replaced, so `detect_format` can no
/// longer name it. The engines still see a corrupt patch — which is the point of the
/// test that uses it.
fn strip_magic(dir: &Path, patch: &Path, name: &str) -> PathBuf {
    let mut payload = fs::read(patch).unwrap();
    payload[..4].copy_from_slice(&[0x00, 0x01, 0x02, 0x03]);
    write(dir, name, &payload)
}

// ---------------------------------------------------------------------------
// 1. Forced format that AGREES with the magic — the everyday case
// ---------------------------------------------------------------------------

#[test]
fn test_force_format_agreeing_with_magic_reports_forced_and_applies() {
    let dir = temp_dir("fmt_agree");
    let (s, t) = pair(180 * 1024, 3);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    for (fmt, ext) in [
        (PatchFormat::Bps, "bps"),
        (PatchFormat::Ips, "ips"),
        (PatchFormat::Xdelta3, "xd3"),
    ] {
        let patch = dir.join(format!("p.{ext}"));
        create(&src, &tgt, &patch, fmt).expect("create patch");
        let out = dir.join(format!("out.{ext}"));
        let report = apply_with_options(&src, &patch, &out, &forced(fmt)).expect("forced apply");
        assert_eq!(report.format, fmt);
        assert!(
            report.format_forced,
            "the report must say the format was declared, not detected"
        );
        assert_bytes_eq(&fs::read(&out).unwrap(), &t, &format!("forced {fmt:?} output"));
        let _ = fs::remove_file(&out);
    }

    let _ = fs::remove_dir_all(&dir);
}

/// The xdelta3 path is the one carrying `-vv` facts, so assert them where they exist
/// and assert their ABSENCE on the RAM paths: inventing window numbers for a format
/// with no window concept is how a verbose log starts lying.
#[test]
fn test_xdelta_report_facts_are_present_only_on_the_xdelta3_path() {
    let dir = temp_dir("fmt_facts");
    let (s, t) = pair(220 * 1024, 19);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    let xd3 = dir.join("p.xd3");
    create(&src, &tgt, &xd3, PatchFormat::Xdelta3).expect("create xd3");
    let out = dir.join("out.rom");
    let r = apply_with_options(&src, &xd3, &out, &forced(PatchFormat::Xdelta3)).expect("apply");
    let windows = r.xdelta_windows.expect("xdelta3 path must report a window count");
    let written = r.xdelta_written_bytes.expect("xdelta3 path must report written bytes");
    assert!(windows >= 1, "a real patch has at least one window");
    assert!(
        written > 0 && written <= t.len() as u64,
        "written bytes must be bounded by the target ({written} vs {})",
        t.len()
    );

    let bps = dir.join("p.bps");
    create(&src, &tgt, &bps, PatchFormat::Bps).expect("create bps");
    let out2 = dir.join("out2.rom");
    let r2 = apply_with_options(&src, &bps, &out2, &forced(PatchFormat::Bps)).expect("apply");
    assert_eq!(
        (r2.xdelta_windows, r2.xdelta_written_bytes),
        (None, None),
        "BPS has no windows; the field must stay None, not 0"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 2. The refusal: forced format contradicts the magic
// ---------------------------------------------------------------------------

#[test]
fn test_force_format_disagreeing_with_magic_is_refused_and_inert() {
    let dir = temp_dir("fmt_clash");
    let (s, t) = pair(150 * 1024, 7);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    let bps = dir.join("p.bps");
    create(&src, &tgt, &bps, PatchFormat::Bps).expect("create bps");

    let out = dir.join("out.rom");
    let err = apply_with_options(&src, &bps, &out, &forced(PatchFormat::Xdelta3))
        .expect_err("BPS magic + forced xdelta3 must be refused");

    match err {
        RomPatchError::FormatMismatch {
            forced,
            detected,
            magic,
        } => {
            assert_eq!(forced, "xdelta3", "must name the format the caller asked for");
            assert_eq!(detected, "BPS", "must name the format the magic states");
            // The magic is the evidence, and BPS1's hex is '42 50 53 31'.
            assert!(
                magic.starts_with("42 50 53 31"),
                "the message must carry the magic bytes, got {magic}"
            );
        }
        other => panic!("expected FormatMismatch, got {other:?}"),
    }

    // Inert: nothing published, no staged temp, source byte-identical.
    assert_absent(&out);
    assert_absent(&dir.join("out.rom.part"));
    assert_bytes_eq(&fs::read(&src).unwrap(), &s, "a refused job must not touch its source");

    let _ = fs::remove_dir_all(&dir);
}

/// A refusal must not heal a journal as a side effect. `apply_inner` reads magic
/// **before** `heal_journal`, so a `--format` disagreement leaves the journal (and the
/// torn source) exactly as found: a refusal is a decision, not a repair.
#[test]
fn test_force_format_refusal_does_not_heal_a_journal() {
    let dir = temp_dir("fmt_refusal_no_heal");
    let (s, t) = pair(120 * 1024, 5);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    let bps = dir.join("p.bps");
    create(&src, &tgt, &bps, PatchFormat::Bps).expect("create bps");

    // A planted journal: `src.bin` is supposedly torn from an interrupted in-place run.
    vcdiff::plant_journal(&src, s.len() as u64, &[(0, &s[..64])]);
    let torn = fs::read(&src).unwrap();
    let journal = vcdiff::journal_name(&src);
    assert!(journal.exists(), "the journal must exist before the job runs");

    let out = dir.join("out.rom");
    let err = apply_with_options(&src, &bps, &out, &forced(PatchFormat::Ips))
        .expect_err("BPS magic + forced IPS must be refused");
    assert!(
        matches!(err, RomPatchError::FormatMismatch { .. }),
        "expected FormatMismatch, got {err:?}"
    );

    // Nothing moved: not the source, not the journal, not the (never created) output.
    assert_bytes_eq(&fs::read(&src).unwrap(), &torn, "source must be untouched by a refusal");
    assert!(journal.exists(), "a refused job must not consume a journal");
    assert_absent(&out);

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 3. Magic the detector cannot name: accepted by the flag, refused by the codec
// ---------------------------------------------------------------------------

/// THE FINDING, asserted rather than assumed: `--format` lifts the detection gate, it
/// does not lift the codec's own magic requirement. Every engine rompatch ships parses
/// its magic at offset 0 (Flips: `BPS1`/`PATCH`; rxdelta: `D6 C3 C4`), so a patch with
/// its magic stripped decodes as a corrupt patch — the engine's own error, not a
/// FormatMismatch, and nothing is published.
#[test]
fn test_forced_format_on_a_magic_stripped_patch_reports_the_engine() {
    let dir = temp_dir("fmt_stripped");
    let (s, t) = pair(200 * 1024, 11);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    for (fmt, ext) in [
        (PatchFormat::Bps, "bps"),
        (PatchFormat::Ips, "ips"),
        (PatchFormat::Xdelta3, "xd3"),
    ] {
        let real = dir.join(format!("p.{ext}"));
        create(&src, &tgt, &real, fmt).expect("create patch");
        let blind = strip_magic(&dir, &real, &format!("blind.{ext}.bin"));

        assert!(
            detect_format(&blind).is_err(),
            "{fmt:?} with stripped magic must not be detectable"
        );

        // The flag accepts it (detection is bypassed)...
        assert_eq!(
            resolve_format(&blind, Some(fmt)).unwrap(),
            fmt,
            "a silent magic must not block a forced format"
        );

        // ...and the engine reports the file for what it is: corrupt, undecodable.
        let out = dir.join(format!("out.{ext}"));
        let err = apply_with_options(&src, &blind, &out, &forced(fmt))
            .expect_err("the codec must refuse a patch with no magic");
        assert!(
            !matches!(err, RomPatchError::FormatMismatch { .. }),
            "the detection gate was lifted, so this must be the engine's own error, got {err:?}"
        );
        assert_absent(&out);
        assert_bytes_eq(&fs::read(&src).unwrap(), &s, "source must survive a failed decode");
    }

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 4. `--format pps` / `--format ups`: accepted tokens, refused at apply time
// ---------------------------------------------------------------------------

#[test]
fn test_flag_tokens_and_alias_and_refusals() {
    assert_eq!(
        PatchFormat::from_flag("xd3"),
        Some(PatchFormat::Xdelta3),
        "xd3 is the scene's extension and our own subcommand name"
    );
    assert_eq!(PatchFormat::from_flag("XDelta3"), Some(PatchFormat::Xdelta3), "case-insensitive");
    assert_eq!(PatchFormat::from_flag("BPS"), Some(PatchFormat::Bps));
    assert_eq!(PatchFormat::from_flag("pps"), Some(PatchFormat::Pps));
    assert_eq!(PatchFormat::from_flag("ups"), Some(PatchFormat::Ups));
    assert_eq!(PatchFormat::from_flag("zst"), None, "unknown tokens are the CLI's exit 2");
    assert_eq!(PatchFormat::from_flag(""), None);

    // FORMAT_FLAG_VALUES is the list the CLI prints; it must match what parses.
    for token in rompatch::FORMAT_FLAG_VALUES {
        assert!(
            PatchFormat::from_flag(token).is_some(),
            "{token} is advertised as accepted but the parser rejects it"
        );
    }
}

/// Accepted-scope decision: `pps`/`ups` are accepted tokens that fail at apply time as
/// `UnsupportedFormat`. Asserted here with a magic-less payload, so they reach the
/// dispatcher instead of being refused by the reconciliation step.
#[test]
fn test_forced_pps_and_ups_are_unsupported_at_apply_time() {
    let dir = temp_dir("fmt_pps_ups");
    let (s, t) = pair(64 * 1024, 2);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    for fmt in [PatchFormat::Pps, PatchFormat::Ups] {
        let blind = write(&dir, &format!("payload.{}.bin", fmt.name()), &t);
        let out = dir.join(format!("out.{}", fmt.name()));
        let err = apply_with_options(&src, &blind, &out, &forced(fmt))
            .expect_err("forced PPS/UPS must be refused");
        assert!(
            matches!(err, RomPatchError::UnsupportedFormat),
            "{fmt:?} must reach UnsupportedFormat, got {err:?}"
        );
        assert_absent(&out);
    }

    // The 4c create dispatcher keeps its behaviour verbatim: same variant, publishes
    // nothing. (Its own test asserts it; this is the cross-check that 4d's routing
    // cannot have changed it.)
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

// ---------------------------------------------------------------------------
// 5. Forced format + the Phase 4a features must not interfere
// ---------------------------------------------------------------------------

/// `--format` and `--in-place` together is legal, and the in-place source guard must
/// still fire first: it costs no writes and it protects the source, so it wins the
/// ordering race against the format reconciliation.
#[test]
fn test_force_format_with_in_place_keeps_the_source_guard_first() {
    let dir = temp_dir("fmt_inplace");
    let (s, t) = pair(140 * 1024, 17);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    let xd3 = dir.join("p.xd3");
    create(&src, &tgt, &xd3, PatchFormat::Xdelta3).expect("create xd3");

    // `-o` pointing at the source, WITHOUT `--in-place`: refused by the source guard,
    // and refused even though the forced format agrees with the magic.
    let err = apply_with_options(&src, &xd3, &src, &forced(PatchFormat::Xdelta3))
        .expect_err("must refuse");
    assert!(
        matches!(err, RomPatchError::SourceIsOutput { .. }),
        "the source guard must win, got {err:?}"
    );
    assert_bytes_eq(&fs::read(&src).unwrap(), &s, "source must survive the refusal");

    // Same job with the flag: applies in place, format still reported as forced.
    let opts = ApplyOptions {
        in_place: true,
        ..forced(PatchFormat::Xdelta3)
    };
    let report = apply_with_options(&src, &xd3, &src, &opts).expect("in-place apply");
    assert!(report.in_place);
    assert!(report.format_forced);
    assert_bytes_eq(&fs::read(&src).unwrap(), &t, "in-place result");

    let _ = fs::remove_dir_all(&dir);
}

/// The idempotent skip is a decoder feature and must survive a forced format. The
/// source is already the target, verification and skip are on, and the format is
/// declared — so the skip fires and writes nothing.
#[test]
fn test_force_format_preserves_the_idempotent_skip() {
    let dir = temp_dir("fmt_skip");
    let (s, t) = pair(160 * 1024, 31);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    let xd3 = dir.join("p.xd3");
    create(&src, &tgt, &xd3, PatchFormat::Xdelta3).expect("create xd3");

    // The source already IS the patched ROM.
    let already = write(&dir, "already.bin", &t);
    let opts = ApplyOptions {
        verify: true,
        idempotent_skip: true,
        expect_after: Some(vcdiff::sha256_hex(&tgt)),
        ..forced(PatchFormat::Xdelta3)
    };
    let out = dir.join("out.rom");
    let report = apply_with_options(&already, &xd3, &out, &opts).expect("second apply");
    assert!(report.skipped, "a forced xdelta3 job must still be able to skip");
    assert!(report.format_forced);
    assert_absent(&out);

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 6. Batch: --format is global for the run, per-job magic still decides
// ---------------------------------------------------------------------------

/// A batch run with a forced format applies it to every job, and a job whose magic
/// contradicts the flag fails **only that job**: a format clash inside a batch is a
/// failed job (exit 1), not a usage error (exit 2), and the other jobs stand.
#[test]
fn test_batch_force_format_is_global_and_per_job_magic_still_decides() {
    use rompatch::{apply_batch, BatchJob, BatchOptions};

    let dir = temp_dir("fmt_batch");
    let (s, t) = pair(150 * 1024, 41);
    let src1 = write(&dir, "a.bin", &s);
    let src2 = write(&dir, "b.bin", &s);
    let src3 = write(&dir, "c.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    // Job 1: a real .bps, magic intact, forced BPS -> applies.
    let bps1 = dir.join("a.bps");
    create(&src1, &tgt, &bps1, PatchFormat::Bps).expect("create a.bps");

    // Job 2: an xdelta3 patch, magic intact, forced BPS -> the clash job.
    let xd3 = dir.join("c.xd3");
    create(&src3, &tgt, &xd3, PatchFormat::Xdelta3).expect("create c.xd3");

    let opts = BatchOptions {
        apply: ApplyOptions {
            verify: false,
            idempotent_skip: false,
            force_format: Some(PatchFormat::Bps),
            ..Default::default()
        },
        threads: Some(2),
        show_progress: false,
        verbose: false,
        ..Default::default()
    };

    let jobs = vec![
        BatchJob::new(&src1, &bps1, dir.join("a.out.bin")),
        BatchJob::new(&src2, &xd3, dir.join("c.out.bin")),
    ];
    let report = apply_batch(&jobs, &opts).expect("batch runs");

    assert_eq!(report.applied(), 1, "the BPS job must apply");
    assert_eq!(report.failed(), 1, "only the magic-clash job may fail");
    assert_bytes_eq(&fs::read(dir.join("a.out.bin")).unwrap(), &t, "job 1");
    assert_absent(&dir.join("c.out.bin"));

    let clash = report.results[1].error.as_ref().expect("clash job has an error");
    assert!(
        matches!(clash, RomPatchError::FormatMismatch { .. }),
        "the clash job must report FormatMismatch, got {clash:?}"
    );
    assert_eq!(
        report.results[1].format,
        PatchFormat::Unknown,
        "a refused job reports no engine, because none was allowed to run"
    );
    assert_bytes_eq(&fs::read(&src3).unwrap(), &s, "clash source untouched");

    let _ = fs::remove_dir_all(&dir);
}

/// `resolve_format` directly: the three-way rule with no apply machinery in the way,
/// including the `n < 4` rule Phase 2 established (a 3-byte file is never a patch we
/// can name) — 4d must not have quietly widened detection.
#[test]
fn test_resolve_format_three_way_rule() {
    let dir = temp_dir("fmt_resolve");
    let (s, _) = pair(4096, 13);
    let bps = write(&dir, "p.bps", b"BPS1 and then some payload bytes");
    let blind = write(&dir, "p.bin", &s);
    // Exactly 3 bytes: under `detect_format`'s `n < 4` floor.
    let tiny = write(&dir, "tiny.bin", &[0xD6, 0xC3, 0x2E]);

    // magic + agreeing force -> accepted, forced.
    assert_eq!(resolve_format(&bps, Some(PatchFormat::Bps)).unwrap(), PatchFormat::Bps);
    // magic + clashing force -> refusal.
    let clash = resolve_format(&bps, Some(PatchFormat::Xdelta3)).expect_err("must clash");
    assert!(matches!(clash, RomPatchError::FormatMismatch { .. }), "{clash:?}");
    // magic + no force -> detected (Phase 2 behaviour, unchanged).
    assert_eq!(
        resolve_format(&bps, None).unwrap(),
        PatchFormat::Bps,
        "detection is unchanged when the flag is absent"
    );
    // no magic: force honoured, no force -> today's UnsupportedFormat.
    assert_eq!(resolve_format(&blind, Some(PatchFormat::Ips)).unwrap(), PatchFormat::Ips);
    assert!(matches!(
        resolve_format(&blind, None),
        Err(RomPatchError::UnsupportedFormat)
    ));
    // The `n < 4` rule survives 4d: a 3-byte file stays undetectable, and a forced
    // format is allowed to try it (the engine will refuse it, see test 3).
    assert_eq!(resolve_format(&tiny, Some(PatchFormat::Xdelta3)).unwrap(), PatchFormat::Xdelta3);
    assert!(matches!(
        resolve_format(&tiny, None),
        Err(RomPatchError::UnsupportedFormat)
    ), "a 3-byte file must stay undetectable (Phase 2 behaviour)");

    let _ = fs::remove_dir_all(&dir);
}
