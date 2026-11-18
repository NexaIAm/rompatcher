//! `-v` step-log tests — Phase 4d.
//!
//! WHAT IS TESTABLE IN THE LIBRARY: the CLI's stdout formatting is a CLI property
//! (probe4d.sh owns it), and the library deliberately does NOT print (DESIGN §6: the
//! engine never writes to a stream it does not own, because a GUI links this crate).
//! So the 4d library surface is batch's *collected* step log:
//!
//!   * `BatchOptions::verbose` gates collection — off means **zero allocation** and
//!     every `BatchResult::steps` stays empty (a normal batch pays nothing for a
//!     feature it is not using);
//!   * `steps` is aligned with the job at the same index, exactly like every other
//!     `BatchResult` field, so the CLI can print blocks in input order while the
//!     workers ran in whatever order rayon chose;
//!   * a step line always carries **its own job's label** — that is what makes a
//!     block printable without interleaving, and the assertion that matters most here.

mod vcdiff;

use std::fs;
use std::path::Path;

use rompatch::{
    apply_batch, ApplyOptions, BatchJob, BatchOptions, PatchFormat, RomPatchError,
};
use vcdiff::{pattern, temp_dir};

fn pair(len: usize, salt: u64) -> (Vec<u8>, Vec<u8>) {
    let s = pattern(len, salt);
    let mut t = s.clone();
    t[len / 4] ^= 0xFF;
    (s, t)
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let p = dir.join(name);
    fs::write(&p, bytes).unwrap();
    p
}

fn quiet_batch(verbose: bool) -> BatchOptions {
    BatchOptions {
        apply: ApplyOptions {
            verify: false,
            idempotent_skip: false,
            ..Default::default()
        },
        threads: Some(3),
        // The CLI refuses `-v` with live bars (exit 2); the library keeps the
        // combination *possible* because the engine's contract is to collect, not to
        // format. Tests use hidden bars, which is what --no-progress gives the CLI.
        show_progress: false,
        verbose,
        ..Default::default()
    }
}

/// `-v` on: every job gets a step block, in input order, each line naming its own job.
#[test]
fn test_batch_verbose_collects_a_step_block_per_job_in_input_order() {
    let dir = temp_dir("v_batch_on");
    let (s, t) = pair(140 * 1024, 71);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    let bps = dir.join("p.bps");
    rompatch::create(&src, &tgt, &bps, PatchFormat::Bps).expect("create bps");
    let ips = dir.join("p.ips");
    rompatch::create(&src, &tgt, &ips, PatchFormat::Ips).expect("create ips");
    let xd3 = dir.join("p.xd3");
    rompatch::create(&src, &tgt, &xd3, PatchFormat::Xdelta3).expect("create xd3");

    let jobs: Vec<BatchJob> = [("a", &bps), ("b", &ips), ("c", &xd3)]
        .iter()
        .enumerate()
        .map(|(i, (tag, patch))| {
            let source = write(&dir, &format!("{tag}.bin"), &s);
            BatchJob::new(source, patch, dir.join(format!("out{i}.bin")))
        })
        .collect();

    let report = apply_batch(&jobs, &quiet_batch(true)).expect("batch");
    assert_eq!(report.applied(), 3);

    for (index, (job, result)) in jobs.iter().zip(&report.results).enumerate() {
        assert_eq!(result.index, index);
        let label = job.label();
        assert!(
            !result.steps.is_empty(),
            "job {index} ({label}) collected no steps with verbose on"
        );
        // Every line of a block belongs to its own job. If a worker ever pushed into
        // another job's vector, the CLI's "blocks in input order" promise is a lie,
        // and rayon would make it visible only intermittently — so assert it per line.
        for line in &result.steps {
            assert!(
                line.contains(&label),
                "job {index} ({label}) has a step line naming someone else: {line}"
            );
        }
        // The block opens with the format line and closes with the publish line: the
        // two facts a log needs to be debuggable (which engine, what landed).
        assert!(
            result.steps[0].contains("format"),
            "job {index}'s first step must name the format: {:?}",
            result.steps[0]
        );
        let last = result.steps.last().unwrap();
        assert!(
            last.contains("published") || last.contains("skipped") || last.contains('✗'),
            "job {index}'s last step must state the outcome: {last}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// `-v` off: nothing collected, nothing allocated. This is the "a normal batch pays
/// nothing" guarantee, and it is what keeps the 4d feature free for the GUI path.
#[test]
fn test_batch_without_verbose_collects_nothing() {
    let dir = temp_dir("v_batch_off");
    let (s, t) = pair(120 * 1024, 73);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    let bps = dir.join("p.bps");
    rompatch::create(&src, &tgt, &bps, PatchFormat::Bps).expect("create bps");
    let ips = dir.join("p.ips");
    rompatch::create(&src, &tgt, &ips, PatchFormat::Ips).expect("create ips");

    let jobs = vec![
        BatchJob::new(write(&dir, "a.bin", &s), &bps, dir.join("o0.bin")),
        BatchJob::new(write(&dir, "b.bin", &s), &ips, dir.join("o1.bin")),
    ];
    let report = apply_batch(&jobs, &quiet_batch(false)).expect("batch");
    assert_eq!(report.applied(), 2, "the run itself must be unaffected by the flag");
    for result in &report.results {
        assert!(
            result.steps.is_empty(),
            "verbose off must collect nothing, got {:?}",
            result.steps
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// A failing job's block ends with the error line, and the blocks of a mixed
/// pass/fail run stay separable: 3 jobs, 2 apply, 1 refused by the 4d format rule.
/// The failure line must land in the failing job's block and nowhere else.
#[test]
fn test_batch_verbose_block_of_a_failed_job_ends_with_its_error() {
    let dir = temp_dir("v_batch_fail");
    let (s, t) = pair(130 * 1024, 79);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    let bps = dir.join("p.bps");
    rompatch::create(&src, &tgt, &bps, PatchFormat::Bps).expect("create bps");
    let xd3 = dir.join("p.xd3");
    rompatch::create(&src, &tgt, &xd3, PatchFormat::Xdelta3).expect("create xd3");

    // Forced format so job 1 hits the 4d clash, and the step line carries the
    // FormatMismatch text. Global force + a per-job magic clash is exactly the
    // combination the CLI prints as a block, so it is worth asserting here.
    let opts = BatchOptions {
        verbose: true,
        show_progress: false,
        threads: Some(2),
        apply: ApplyOptions {
            verify: false,
            idempotent_skip: false,
            force_format: Some(PatchFormat::Bps),
            ..Default::default()
        },
        ..Default::default()
    };

    let jobs = vec![
        BatchJob::new(write(&dir, "ok.bin", &s), &bps, dir.join("o0.bin")),
        BatchJob::new(write(&dir, "clash.bin", &s), &xd3, dir.join("o1.bin")),
    ];
    let report = apply_batch(&jobs, &opts).expect("batch");
    assert_eq!(report.applied(), 1);
    assert_eq!(report.failed(), 1);

    let ok = &report.results[0];
    let clash = &report.results[1];
    assert!(ok.error.is_none() && clash.error.is_some());

    let last = clash.steps.last().expect("clash job has steps");
    // `✗` and the job's own label: batch's error_line() truncates long messages to 56
    // chars (one row per line is a batch rule), so the refusal's own words are not a
    // stable marker — the failure glyph is.
    assert!(
        last.contains("clash.bin") && last.contains('✗'),
        "the failing block must end with its own failure line: {last}"
    );
    // The passing block must not have absorbed it.
    assert!(
        ok.steps.iter().all(|l| !l.contains('✗')),
        "the passing job's block absorbed the failing job's line: {:?}",
        ok.steps
    );
    // The forced format is visible in the block (the log must say declared-vs-detected).
    assert!(
        ok.steps.iter().any(|l| l.contains("forced")),
        "a forced run's block must say the format was forced: {:?}",
        ok.steps
    );

    match clash.error.as_ref().unwrap() {
        RomPatchError::FormatMismatch { .. } => {}
        other => panic!("expected FormatMismatch, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
}

/// `-v` reports a healed journal inside the block: batch already surfaces journal
/// recovery as a table annotation, and the step log has to tell the same story,
/// because for BPS/IPS there is no other line that mentions it at all.
#[test]
fn test_batch_verbose_step_mentions_a_healed_journal() {
    let dir = temp_dir("v_batch_journal");
    let (s, t) = pair(120 * 1024, 83);
    let src = write(&dir, "src.bin", &s);
    let tgt = write(&dir, "tgt.bin", &t);

    let bps = dir.join("p.bps");
    rompatch::create(&src, &tgt, &bps, PatchFormat::Bps).expect("create bps");

    let job_source = write(&dir, "torn.bin", &s);
    vcdiff::plant_journal(&job_source, s.len() as u64, &[(0, &s[..64])]);

    let jobs = vec![BatchJob::new(&job_source, &bps, dir.join("o.bin"))];
    let report = apply_batch(&jobs, &quiet_batch(true)).expect("batch");
    let result = &report.results[0];

    assert!(
        result.journal_recovered,
        "the job must report that it healed a journal"
    );
    assert!(
        result.steps.iter().any(|l| l.contains("journal")),
        "the step block must mention the journal: {:?}",
        result.steps
    );

    let _ = fs::remove_dir_all(&dir);
}
