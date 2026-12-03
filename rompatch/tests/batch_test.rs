//! Parallel batch mode tests (Phase 3, last item).
//!
//! The property that matters most here is *alignment*: `results[i]` must
//! describe `jobs[i]`, and progress row `i` must belong to job `i`. Neither is
//! obvious, because rayon steals work LIFO (so job N-1 usually runs first) while
//! we want rows to appear in the order the user typed them.

mod vcdiff;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, TermLike};

use rompatch::{
    apply_batch, apply_batch_with_progress, BatchJob, BatchOptions, BatchReport, JobStatus,
    PatchFormat,
};
use vcdiff::{
    assert_absent, assert_bytes_eq, fixture, patch_that_fails_midstream, pattern, staged_name,
    temp_dir,
};

// ---------------------------------------------------------------------------
// A virtual terminal, so progress layout can be asserted without a real TTY.
//
// WHY not indicatif's InMemoryTerm: it lives behind the `in_memory` feature
// (pulls in vt100), and `ProgressDrawTarget` is not `Clone`, so the only way to
// read the screen back out is to share state with the recorder up front. This
// implements exactly the handful of `TermLike` calls indicatif actually makes
// (verified by reading draw_target.rs) — no escape-sequence emulation needed.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct VT(Arc<Mutex<VtState>>);

#[derive(Debug)]
struct VtState {
    rows: Vec<Vec<char>>,
    width: u16,
    height: u16,
    row: usize,
    col: usize,
}

impl VT {
    fn new(width: u16, height: u16) -> Self {
        VT(Arc::new(Mutex::new(VtState {
            rows: vec![vec![' '; width as usize]; height as usize],
            width,
            height,
            row: 0,
            col: 0,
        })))
    }

    /// Screen contents with trailing blank lines removed.
    fn contents(&self) -> Vec<String> {
        let state = self.0.lock().unwrap();
        let mut lines: Vec<String> = state
            .rows
            .iter()
            .map(|r| r.iter().collect::<String>().trim_end().to_string())
            .collect();
        while lines.last().map(|l| l.is_empty()).unwrap_or(false) {
            lines.pop();
        }
        lines
    }
}

impl TermLike for VT {
    fn width(&self) -> u16 {
        self.0.lock().unwrap().width
    }

    fn height(&self) -> u16 {
        self.0.lock().unwrap().height
    }

    fn move_cursor_up(&self, n: usize) -> std::io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.row = s.row.saturating_sub(n);
        Ok(())
    }

    fn move_cursor_down(&self, n: usize) -> std::io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.row = (s.row + n).min(s.height as usize - 1);
        Ok(())
    }

    fn move_cursor_right(&self, n: usize) -> std::io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.col = (s.col + n).min(s.width as usize - 1);
        Ok(())
    }

    fn move_cursor_left(&self, n: usize) -> std::io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.col = s.col.saturating_sub(n);
        Ok(())
    }

    fn write_str(&self, text: &str) -> std::io::Result<()> {
        let mut s = self.0.lock().unwrap();
        // Copy the cursor out first: indexing `s.rows[s.row][s.col]` while also
        // mutating `s.rows` is a borrow error (rows borrows s mutably, row/col
        // borrow it immutably).
        let (row, col) = (s.row, s.col);
        for (i, ch) in text.chars().enumerate() {
            if col + i >= s.width as usize {
                break;
            }
            s.rows[row][col + i] = ch;
        }
        s.col = (col + text.chars().count()).min(s.width as usize - 1);
        Ok(())
    }

    fn write_line(&self, text: &str) -> std::io::Result<()> {
        self.write_str(text)?;
        let mut s = self.0.lock().unwrap();
        s.row = (s.row + 1).min(s.height as usize - 1);
        s.col = 0;
        Ok(())
    }

    fn clear_line(&self) -> std::io::Result<()> {
        let mut s = self.0.lock().unwrap();
        let row = s.row;
        s.rows[row].fill(' ');
        s.col = 0;
        Ok(())
    }

    fn flush(&self) -> std::io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn quiet_opts(threads: usize) -> BatchOptions {
    BatchOptions {
        show_progress: false,
        threads: Some(threads),
        ..Default::default()
    }
}

/// A set of independent, real patch jobs of mixed size.
fn make_jobs(dir: &Path, count: usize) -> Vec<BatchJob> {
    (1..=count)
        .map(|i| {
            let f = fixture(dir, &format!("game{i}"), 256 * 1024 * i, i as u64, &format!("-{i}-PATCHED"));
            BatchJob::new(&f.source, &f.patch, dir.join(format!("game{i}.patched.bin")))
        })
        .collect()
}

/// Every applied output must be bit-identical to the fixture's expected target.
fn assert_outputs_match(dir: &Path, jobs: &[BatchJob], report: &BatchReport) {
    for (i, job) in jobs.iter().enumerate() {
        let expected_name = dir.join(format!("game{}.expected", i + 1));
        if !expected_name.exists() {
            continue;
        }
        let expected = fs::read(&expected_name).unwrap();
        match report.results[i].status {
            JobStatus::Applied => {
                // assert_bytes_eq, not assert_eq!: Debug-printing two multi-MiB
                // Vec<u8>s on failure buries the test summary in the log.
                assert_bytes_eq(
                    &fs::read(&job.output).unwrap(),
                    &expected,
                    &format!("job {i} ({}) output is not bit-identical", job.label()),
                );
            }
            JobStatus::Skipped | JobStatus::Failed => assert_absent(&job.output),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The core guarantee: results are aligned with the input job list, even though
/// rayon may have executed the jobs in a different order.
#[test]
fn test_results_are_aligned_with_jobs() {
    let dir = temp_dir("batch_align");
    let jobs = make_jobs(&dir, 8);

    let report = apply_batch(&jobs, &quiet_opts(8)).expect("batch");

    assert_eq!(report.results.len(), jobs.len());

    for (i, result) in report.results.iter().enumerate() {
        // `index` must name the job it came from...
        assert_eq!(result.index, i, "results must preserve input order");
        // ...and the output path we get from it must be that job's output.
        let expected_size = match result.status {
            JobStatus::Applied => fs::metadata(&jobs[i].output).unwrap().len(),
            _ => 0,
        };
        assert_eq!(
            result.output_size, expected_size,
            "result {i} size does not match job {} on disk",
            jobs[i].label()
        );
    }

    // Labels, in order: a cheap sanity check that job i is still game{i}.bin.
    let labels: Vec<String> = jobs.iter().map(|j| j.label()).collect();
    assert_eq!(labels, (1..=8).map(|i| format!("game{i}.bin")).collect::<Vec<_>>());

    assert_eq!(report.applied(), 8, "all jobs should have applied");
    assert_eq!(report.failed(), 0);
    assert_outputs_match(&dir, &jobs, &report);

    let _ = fs::remove_dir_all(&dir);
}

/// One broken patch must not take the rest of the batch down with it.
#[test]
fn test_failure_is_isolated_per_job() {
    let dir = temp_dir("batch_isolate");
    let mut jobs = make_jobs(&dir, 4);

    // Job 2 (index 1) gets a patch that fails after writing 4096 bytes.
    let (bad_patch, bytes_written) = patch_that_fails_midstream();
    let bad = dir.join("broken.xd3");
    fs::write(&bad, &bad_patch).unwrap();
    jobs[1] = BatchJob::new(&jobs[1].source, &bad, dir.join("broken.patched.bin"));

    // Job 4 gets something that is not a patch at all.
    let notes = dir.join("notes.txt");
    fs::write(&notes, b"not a patch").unwrap();
    jobs[3] = BatchJob::new(&jobs[3].source, &notes, dir.join("notes.patched.bin"));

    let report = apply_batch(&jobs, &quiet_opts(4)).expect("batch");

    assert_eq!(report.applied(), 2, "two good jobs must still succeed");
    assert_eq!(report.failed(), 2, "two bad jobs must be reported as failures");
    assert_eq!(report.results[1].status, JobStatus::Failed);
    assert_eq!(report.results[3].status, JobStatus::Failed);
    assert!(report.results[1].error.is_some());
    assert!(
        report.results[3].format == PatchFormat::Unknown,
        "unrecognizable patch should not report a format"
    );

    // The failures left nothing behind — no output, no staged temp file.
    for idx in [1usize, 3] {
        assert_absent(&jobs[idx].output);
        assert_absent(&staged_name(&jobs[idx].output));
    }
    // And the two successes are correct.
    assert_outputs_match(&dir, &jobs, &report);

    // A batch with any failure is visible in the report (the CLI maps this to exit 1).
    assert!(report.failed() > 0);
    assert!(bytes_written > 0, "fixture must write bytes before failing");

    let _ = fs::remove_dir_all(&dir);
}

/// Batch mode must keep the Phase 3 output-safety rules for every job.
#[test]
fn test_no_partial_or_stray_files_anywhere() {
    let dir = temp_dir("batch_no_strays");
    let jobs = make_jobs(&dir, 6);
    let report = apply_batch(&jobs, &quiet_opts(3)).expect("batch");

    let stray: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".part"))
        .collect();
    assert!(stray.is_empty(), "staged .part files left behind: {stray:?}");

    assert_eq!(report.applied(), 6);
    for job in &jobs {
        assert!(job.output.exists(), "{} should exist", job.output.display());
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Row order in the terminal must follow the job order, not rayon's LIFO order.
#[test]
fn test_progress_rows_follow_job_order() {
    let dir = temp_dir("batch_row_order");
    let jobs = make_jobs(&dir, 6);
    let labels: Vec<String> = jobs.iter().map(|j| j.label()).collect();

    let vt = VT::new(120, 40);
    let mp = MultiProgress::with_draw_target(ProgressDrawTarget::term_like(Box::new(vt.clone())));

    let opts = BatchOptions {
        // A tick interval keeps the spinner rows animating; the ticker thread is
        // what makes rows visible before their job even starts.
        tick_interval: std::time::Duration::from_millis(10),
        threads: Some(6),
        ..Default::default()
    };

    let report = apply_batch_with_progress(&jobs, &opts, &mp).expect("batch");
    assert_eq!(report.applied(), 6);

    let lines = vt.contents();
    assert!(
        !lines.is_empty(),
        "nothing was drawn — the virtual terminal saw no frames"
    );

    // Keep only the rows that belong to a job. indicatif redraws the whole
    // MultiProgress on every tick and reaps finished bars, so transient rows
    // (like the header) may not survive to the final frame; the *relative order
    // of the job rows* is the invariant we actually rely on.
    let job_rows: Vec<&String> = lines.iter().filter(|l| labels.iter().any(|x| l.contains(x))).collect();

    assert_eq!(
        job_rows.len(),
        labels.len(),
        "expected one row per job, got {} rows: {job_rows:#?}",
        job_rows.len()
    );

    // Row order must match job order, not rayon's LIFO execution order.
    let order: Vec<usize> = job_rows
        .iter()
        .map(|row| {
            labels
                .iter()
                .position(|l| row.contains(l))
                .expect("row matched no job")
        })
        .collect();
    assert_eq!(
        order,
        (0..labels.len()).collect::<Vec<usize>>(),
        "progress rows must follow job order; got row order {order:?}"
    );

    for (i, row) in job_rows.iter().enumerate() {
        assert!(
            row.contains("✓"),
            "finished row {i} for {} should show success: {row:?}",
            labels[i]
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// A finished bar must show the bytes it actually wrote — never a fabricated
/// full bar. (This is exactly what made a 0-byte skip look successful in 0.1.0.)
#[test]
fn test_progress_bar_reflects_real_bytes() {
    let dir = temp_dir("batch_bar_bytes");
    // 2 MiB so the byte count is distinctive in the rendered row.
    let f = fixture(&dir, "game1", 2 * 1024 * 1024, 1, "-PATCHED");
    let jobs = vec![BatchJob::new(&f.source, &f.patch, dir.join("game1.patched.bin"))];

    let vt = VT::new(120, 20);
    let mp = MultiProgress::with_draw_target(ProgressDrawTarget::term_like(Box::new(vt.clone())));
    let report = apply_batch_with_progress(
        &jobs,
        &BatchOptions {
            tick_interval: std::time::Duration::from_millis(10),
            ..Default::default()
        },
        &mp,
    )
    .expect("batch");

    assert_eq!(report.applied(), 1);
    let rows = vt.contents();
    let row = rows
        .iter()
        .find(|l| l.contains("game1.bin"))
        .expect("job row missing");
    assert!(
        row.contains("2.00 MiB"),
        "row should report the real output size, got: {row:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Skipped jobs must be reported as skipped and must not create outputs.
#[test]
fn test_batch_reports_skips_without_output_files() {
    let dir = temp_dir("batch_skip");
    // Patch once via the library, then batch the *already patched* results.
    let f = fixture(&dir, "game1", 512 * 1024, 1, "-PATCHED");
    let patched = dir.join("game1.patched.bin");
    rompatch::apply(&f.source, &f.patch, &patched).expect("warm-up apply");

    // Batch job: source is the patched file. Without a hash, skip cannot fire,
    // so this first checks that a plain re-apply still produces correct output...
    let jobs = vec![BatchJob::new(&patched, &f.patch, dir.join("again.patched.bin"))];
    let report = apply_batch(&jobs, &quiet_opts(2)).expect("batch");
    assert_eq!(report.applied(), 1);
    assert_bytes_eq(
        &fs::read(dir.join("again.patched.bin")).unwrap(),
        &f.expected_bytes,
        "re-apply output wrong",
    );

    // ...then with the target hash supplied, the same job skips and writes nothing.
    let expect_after = vcdiff::sha256_hex(&f.expected);
    let opts = BatchOptions {
        apply: rompatch::ApplyOptions {
            expect_after: Some(expect_after),
            ..Default::default()
        },
        threads: Some(2),
        show_progress: false,
        tick_interval: std::time::Duration::from_millis(10),
        // Phase 4d: this test asserts table/skip behaviour, not step logs, so it
        // opts out explicitly (steps are collected only when verbose is set).
        verbose: false,
    };
    let jobs2 = vec![BatchJob::new(&patched, &f.patch, dir.join("skipped.patched.bin"))];
    let report2 = apply_batch(&jobs2, &opts).expect("batch");

    assert_eq!(report2.skipped(), 1, "job should be skipped, not applied");
    assert_eq!(report2.applied(), 0);
    assert_eq!(report2.results[0].status, JobStatus::Skipped);
    assert_absent(&jobs2[0].output);
    assert_absent(&staged_name(&jobs2[0].output));

    let _ = fs::remove_dir_all(&dir);
}

/// `--jobs 1` must behave exactly like running the jobs one at a time.
#[test]
fn test_single_thread_batch_is_correct() {
    let dir = temp_dir("batch_single_thread");
    let jobs = make_jobs(&dir, 5);
    let report = apply_batch(&jobs, &quiet_opts(1)).expect("batch");

    assert_eq!(report.applied(), 5);
    assert_eq!(report.threads_used, 1);
    assert_outputs_match(&dir, &jobs, &report);

    let _ = fs::remove_dir_all(&dir);
}

/// Parallel must actually be parallel — but only asserted where the machine
/// can deliver it (a 1-core container would make this assertion meaningless).
#[test]
fn test_batch_is_faster_than_sequential_when_parallel_possible() {
    if rayon::current_num_threads() < 2 {
        eprintln!("skipping: single-core machine, no parallel speedup to measure");
        return;
    }

    let dir = temp_dir("batch_speedup");
    // Big enough that patching dominates the measurement.
    let jobs: Vec<BatchJob> = (1..=8)
        .map(|i| {
            let f = fixture(&dir, &format!("game{i}"), 4 * 1024 * 1024, i as u64, "-BIG");
            BatchJob::new(&f.source, &f.patch, dir.join(format!("game{i}.patched.bin")))
        })
        .collect();

    let seq_opts = quiet_opts(1);
    // The parallel run writes the SAME outputs the sequential run just
    // published: this test measures worker scaling, not the collision policy
    // (which has its own tests), so it opts in overwriting explicitly.
    let mut par_opts = quiet_opts(8);
    par_opts.apply.allow_overwrite = true;

    let seq = apply_batch(&jobs, &seq_opts).expect("sequential batch");
    let par = apply_batch(&jobs, &par_opts).expect("parallel batch");

    assert_eq!(seq.applied(), 8);
    assert_eq!(par.applied(), 8);

    eprintln!(
        "sequential: {} ms, parallel(8 workers): {} ms",
        seq.total_ms, par.total_ms
    );
    assert!(
        par.total_ms < seq.total_ms,
        "parallel batch ({} ms) should beat sequential ({} ms)",
        par.total_ms,
        seq.total_ms
    );

    let _ = fs::remove_dir_all(&dir);
}

/// An empty batch is a valid, boring no-op (the CLI guards it, the library must not panic).
#[test]
fn test_empty_batch_is_a_noop() {
    let dir = temp_dir("batch_empty");
    let report = apply_batch(&[], &quiet_opts(4)).expect("empty batch");

    assert!(report.results.is_empty());
    assert_eq!(report.applied(), 0);
    assert_eq!(report.failed(), 0);
    assert_eq!(report.total_bytes(), 0);

    let _ = fs::remove_dir_all(&dir);
}

/// Batch jobs keep the source/output safety guard too: a job whose output is its
/// own source fails that job, not the whole run.
#[test]
fn test_in_place_job_fails_without_destroying_the_source() {
    let dir = temp_dir("batch_in_place_job");
    let f = fixture(&dir, "game1", 1024 * 1024, 1, "-PATCHED");
    let before = fs::read(&f.source).unwrap();

    // Deliberately illegal job: output == source.
    let f2 = fixture(&dir, "game2", 1024 * 1024, 2, "-OTHER");
    let jobs = vec![
        BatchJob::new(&f.source, &f.patch, &f.source),
        BatchJob::new(&f2.source, &f2.patch, dir.join("game2.patched.bin")),
    ];

    let report = apply_batch(&jobs, &quiet_opts(2)).expect("batch");

    assert_eq!(report.failed(), 1, "the illegal job must fail");
    assert_eq!(report.applied(), 1, "the legal job must still succeed");
    assert_bytes_eq(&fs::read(&f.source).unwrap(), &before, "the source ROM was modified by a refused job");

    let err = report.results[0].error.as_ref().expect("error recorded");
    assert!(
        matches!(err, rompatch::RomPatchError::SourceIsOutput { .. }),
        "expected SourceIsOutput, got {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// `BatchOptions::threads: None` must fall back to rayon's default, and never 0.
#[test]
fn test_default_thread_count_is_sane() {
    let dir = temp_dir("batch_default_threads");
    let jobs = make_jobs(&dir, 3);
    let opts = BatchOptions {
        show_progress: false,
        ..Default::default()
    };
    let report = apply_batch(&jobs, &opts).expect("batch");

    assert!(report.threads_used >= 1, "worker count must be at least 1");
    assert!(report.threads_used <= rayon::current_num_threads().max(1));
    assert_eq!(report.applied(), 3);
    assert_outputs_match(&dir, &jobs, &report);

    let _ = fs::remove_dir_all(&dir);
}

/// Human-readable byte formatting is used in the CLI table; keep it honest.
#[test]
fn test_human_bytes_formatting() {
    assert_eq!(rompatch::human_bytes(0), "0 B");
    assert_eq!(rompatch::human_bytes(1023), "1023 B");
    assert_eq!(rompatch::human_bytes(1024), "1.00 KiB");
    assert_eq!(rompatch::human_bytes(2 * 1024 * 1024), "2.00 MiB");
    assert_eq!(rompatch::human_bytes(1024 * 1024 * 1024), "1.00 GiB");
}

/// The engine receives a caller-owned bar via `XdeltaOptions::progress` and must
/// use it without finishing it: batch mode owns the row lifecycle (it sets the
/// final message itself). Verified directly against `apply_xdelta3()`.
#[test]
fn test_caller_owned_bar_is_not_finished_by_the_engine() {
    let dir = temp_dir("batch_bar_ownership");
    let f = fixture(&dir, "game1", 1024 * 1024, 1, "-PATCHED");

    let bar = ProgressBar::hidden(); // hidden: no terminal needed, state still tracked
    let opts = rompatch::XdeltaOptions {
        progress: Some(bar.clone()),
        idempotent_skip: false,
        ..Default::default()
    };

    let out = dir.join("o.bin");
    let report = rompatch::xdelta::apply_xdelta3(&f.source, &f.patch, &out, &opts)
        .expect("apply with caller-owned bar");
    assert!(report.applied);
    assert_bytes_eq(&fs::read(&out).unwrap(), &f.expected_bytes, "apply with caller bar wrong");

    // The engine wrote through the bar and set its length, but never finished it.
    assert!(!bar.is_finished(), "engine must not finish a caller-owned bar");
    assert_eq!(
        bar.length(),
        Some(f.expected_bytes.len() as u64),
        "engine should have told the bar how much work there is"
    );
    assert_eq!(bar.position(), f.expected_bytes.len() as u64, "bar must reflect real bytes");

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 2026-12-03 audit: collision policy in batch runs. A pre-existing output
// fails ONE job (the rest stand); duplicate outputs refuse the WHOLE run, as
// two jobs would race the same `<out>.part` staging file.
// ---------------------------------------------------------------------------

#[test]
fn test_batch_refuses_duplicate_outputs() {
    let dir = temp_dir("batch_dup_out");
    let f1 = fixture(&dir, "one", 64 * 1024, 11, "-ELEVEN");
    let f2 = fixture(&dir, "two", 64 * 1024, 12, "-TWELVE");
    let shared = dir.join("shared.patched.bin");
    let jobs = vec![
        BatchJob::new(&f1.source, &f1.patch, &shared),
        BatchJob::new(&f2.source, &f2.patch, &shared),
    ];

    let err = apply_batch(&jobs, &quiet_opts(2))
        .expect_err("duplicate outputs must refuse the whole run");
    match &err {
        rompatch::RomPatchError::Batch(msg) => {
            assert!(msg.contains("duplicate output"), "got: {msg}")
        }
        other => panic!("expected Batch(duplicate output), got {other:?}"),
    }
    // Refused up front: nothing was written, not even a staging file.
    assert_absent(&shared);
    assert_absent(&staged_name(&shared));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_batch_existing_output_fails_one_job_and_the_rest_stand() {
    let dir = temp_dir("batch_collision");
    let f1 = fixture(&dir, "one", 64 * 1024, 13, "-THIRTEEN");
    let f2 = fixture(&dir, "two", 64 * 1024, 14, "-FOURTEEN");

    // Job 1's output already exists (a previous run's result on disk).
    let out1 = dir.join("one.patched.bin");
    fs::write(&out1, b"OLD RUN OUTPUT").unwrap();
    let out2 = dir.join("two.patched.bin");

    let jobs = vec![
        BatchJob::new(&f1.source, &f1.patch, &out1),
        BatchJob::new(&f2.source, &f2.patch, &out2),
    ];
    let report = apply_batch(&jobs, &quiet_opts(2)).expect("batch runs; one job fails");

    assert_eq!(report.failed(), 1, "the colliding job fails");
    assert_eq!(report.applied(), 1, "the other job stands");
    // The failed job's pre-existing file is untouched...
    assert_eq!(fs::read(&out1).unwrap(), b"OLD RUN OUTPUT");
    // ...and the standing job's output is real.
    assert_bytes_eq(&fs::read(&out2).unwrap(), &f2.expected_bytes, "job 2 output");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_batch_overwrite_applies_over_existing_outputs() {
    let dir = temp_dir("batch_overwrite");
    let f = fixture(&dir, "game", 64 * 1024, 15, "-FIFTEEN");
    let out = dir.join("game.patched.bin");
    fs::write(&out, b"OLD RUN OUTPUT").unwrap();

    let jobs = vec![BatchJob::new(&f.source, &f.patch, &out)];
    let mut opts = quiet_opts(2);
    opts.apply.allow_overwrite = true;
    let report = apply_batch(&jobs, &opts).expect("batch with --overwrite");

    assert_eq!(report.applied(), 1);
    assert_bytes_eq(&fs::read(&out).unwrap(), &f.expected_bytes, "overwritten output");

    let _ = fs::remove_dir_all(&dir);
}

/// Silence "unused" for PathBuf when a test variant is cfg'd out.
const _: fn(&PathBuf) = |_| {};

#[allow(dead_code)]
fn unused_pattern_reference() -> Vec<u8> {
    pattern(16, 0)
}
