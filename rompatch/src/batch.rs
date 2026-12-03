//! Parallel multi-file patching.
//!
//! WHY rayon here: a patch runner for a ROM collection spends most of its time
//! waiting on I/O and single-threaded decode. Our library engines (Flips via C,
//! rxdelta) are per-file stateless, so N files map cleanly onto N rayon jobs.
//!
//! ## The progress-bar ordering trick (the subtle part)
//!
//! `rayon` steals work LIFO from the *back* of the job list, so job N-1 usually
//! starts first. If we created each `ProgressBar` inside its worker, rows would
//! appear in completion order and jump around the terminal.
//!
//! Instead we create **all** bars up front and `MultiProgress::add()` them in
//! input order. indicatif then renders members strictly in `ordering` (its
//! internal insert order), and `MultiProgressAlignment::Top` (the default) pins
//! those rows while the set changes. A finished bar only becomes a "zombie" (and
//! is reaped) when its last `ProgressBar` handle drops — and the batch driver
//! deliberately keeps one strong handle per bar until every job is done.
//!
//! Net effect: **row i always belongs to job i**, regardless of execution order.
//! `results` is likewise aligned with `jobs` because `ParallelIterator::collect`
//! preserves input order.

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use indicatif::{
    MultiProgress, MultiProgressAlignment, ProgressBar, ProgressDrawTarget, ProgressFinish,
    ProgressStyle,
};
use rayon::prelude::*;

use crate::{ApplyOptions, PatchFormat, RomPatchError};

/// Spin animation interval for jobs whose output size is unknown up front
/// (BPS/IPS build the whole output in RAM, so there is nothing to count).
pub const DEFAULT_TICK_INTERVAL: Duration = Duration::from_millis(120);

/// One unit of work: apply `patch` to `source`, writing to `output`.
///
/// The two hash fields are Phase 4b: a batch run's jobs each need their *own*
/// hashes (they come from a manifest, one line per job), which a single CLI flag
/// cannot express. `None` means "this job has no hash" — the job then runs
/// unverified, exactly like batch v1.
#[derive(Debug, Clone)]
pub struct BatchJob {
    pub source: PathBuf,
    pub patch: PathBuf,
    pub output: PathBuf,
    /// Expected **source** SHA-256 (hex): the check that can stop a wrong patch
    /// before any file is touched.
    pub expect_before: Option<String>,
    /// Expected **output** SHA-256 (hex): enables verification *and* idempotent
    /// skip for every format, not just xdelta3.
    pub expect_after: Option<String>,
}

impl BatchJob {
    pub fn new(source: impl Into<PathBuf>, patch: impl Into<PathBuf>, output: impl Into<PathBuf>) -> Self {
        BatchJob {
            source: source.into(),
            patch: patch.into(),
            output: output.into(),
            expect_before: None,
            expect_after: None,
        }
    }

    /// Attach the manifest's hashes to this job.
    pub fn with_hashes(mut self, expect_before: Option<String>, expect_after: Option<String>) -> Self {
        self.expect_before = expect_before;
        self.expect_after = expect_after;
        self
    }

    /// Short label used in progress rows and the results table.
    pub fn label(&self) -> String {
        self.source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.source.display().to_string())
    }
}

/// Options for [`apply_batch`].
#[derive(Debug, Clone)]
pub struct BatchOptions {
    /// Verification/idempotency options shared by every job.
    pub apply: ApplyOptions,
    /// Worker threads. `None` uses rayon's default (number of logical cores).
    pub threads: Option<usize>,
    /// Draw live progress bars (false → fully hidden, no ANSI output at all).
    pub show_progress: bool,
    /// Spinner animation interval.
    pub tick_interval: Duration,
    /// Collect a per-job step log into [`BatchResult::steps`] (Phase 4d `-v`).
    ///
    /// WHY the engine collects instead of printing: jobs run on rayon workers, so a
    /// worker that printed would shred the progress rows and interleave jobs (a batch
    /// log you cannot read is not a log). The CLI prints the blocks **after the run,
    /// in input order** — which is also why the CLI refuses `-v` together with live
    /// bars (exit 2): the two are not combinable, and one of them has to lose.
    /// Off by default: a normal batch pays nothing for it.
    pub verbose: bool,
}

impl Default for BatchOptions {
    fn default() -> Self {
        BatchOptions {
            apply: ApplyOptions::default(),
            threads: None,
            show_progress: true,
            tick_interval: DEFAULT_TICK_INTERVAL,
            verbose: false,
        }
    }
}

/// Outcome of a single job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    /// Patch applied and output published.
    Applied,
    /// Nothing to do: source already matched the patch target (xdelta3 only).
    Skipped,
    /// Job failed; no output file was left behind.
    Failed,
}

/// Result of one job, always aligned with the input job at the same index.
#[derive(Debug)]
pub struct BatchResult {
    pub index: usize,
    pub status: JobStatus,
    /// Detected format, or `None` if detection itself failed.
    pub format: PatchFormat,
    pub output_size: u64,
    pub elapsed_ms: u64,
    pub source_verified: bool,
    /// True when this job rewrote its own source (`--in-place`). Reported rather
    /// than left for the caller to infer from the paths, because "where the bytes
    /// actually landed" is exactly what a batch log is for.
    pub in_place: bool,
    /// True when a `<source>.xdelta-journal.tmp` left by an interrupted run was
    /// replayed before this job ran: the source was torn, healed, then patched.
    /// A results table must not let that pass silently.
    pub journal_recovered: bool,
    /// `Some` only when `status == Failed`.
    pub error: Option<RomPatchError>,
    /// Phase 4d `-v`: the job's step lines, in execution order, **only collected
    /// when [`BatchOptions::verbose`]** is set (empty otherwise). Aligned with the
    /// job like every other field. Composed by the engine, printed by the CLI.
    pub steps: Vec<String>,
}

impl BatchResult {
    pub fn succeeded(&self) -> bool {
        matches!(self.status, JobStatus::Applied | JobStatus::Skipped)
    }
}

/// Aggregated outcome of a batch.
#[derive(Debug)]
pub struct BatchReport {
    /// One entry per job, **in input order**.
    pub results: Vec<BatchResult>,
    pub total_ms: u64,
    pub threads_used: usize,
}

impl BatchReport {
    fn count(&self, status: JobStatus) -> usize {
        self.results.iter().filter(|r| r.status == status).count()
    }
    pub fn applied(&self) -> usize {
        self.count(JobStatus::Applied)
    }
    pub fn skipped(&self) -> usize {
        self.count(JobStatus::Skipped)
    }
    pub fn failed(&self) -> usize {
        self.count(JobStatus::Failed)
    }
    pub fn total_bytes(&self) -> u64 {
        self.results.iter().map(|r| r.output_size).sum()
    }
}

/// Human-readable byte count (kept local so batch output is stable and short).
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}

/// Styles for the two kinds of rows we draw.
fn bar_style() -> ProgressStyle {
    ProgressStyle::with_template("{msg} {bar:36} {bytes:>10}/{total_bytes:>10} {elapsed}")
        .expect("valid batch bar template")
        .progress_chars("█▓▒░")
}

fn spinner_style() -> ProgressStyle {
    ProgressStyle::with_template("{spinner} {msg}")
        .expect("valid batch spinner template")
        .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")
}

/// Final row for jobs that have nothing more to show (no fake bar, just text).
fn text_style() -> ProgressStyle {
    ProgressStyle::with_template("{msg}").expect("valid batch text template")
}

/// Run every job in parallel and collect results in input order.
///
/// This variant owns its progress display (stderr, or hidden when
/// `opts.show_progress` is false). Use [`apply_batch_with_progress`] when the
/// caller owns the `MultiProgress` — the CLI embeds its own layout, tests use a
/// virtual terminal, and a GUI would substitute its own widgets.
///
/// An `Err` return is reserved for *batch-level* failures (e.g. the rayon pool
/// could not be created). Individual patch failures are reported per job in
/// [`BatchReport::results`], so one bad patch never aborts the run.
pub fn apply_batch(jobs: &[BatchJob], opts: &BatchOptions) -> Result<BatchReport, RomPatchError> {
    let draw_target = if opts.show_progress {
        ProgressDrawTarget::stderr()
    } else {
        ProgressDrawTarget::hidden()
    };
    let mp = MultiProgress::with_draw_target(draw_target);
    mp.set_alignment(MultiProgressAlignment::Top);

    let report = apply_batch_inner(jobs, opts, &mp)?;
    mp.clear().ok();
    Ok(report)
}

/// Like [`apply_batch`], but drawing into a caller-owned `MultiProgress`.
///
/// The caller keeps control of the draw target and of what happens to the rows
/// afterwards; this function does NOT clear `mp`, since it is not ours.
pub fn apply_batch_with_progress(
    jobs: &[BatchJob],
    opts: &BatchOptions,
    mp: &MultiProgress,
) -> Result<BatchReport, RomPatchError> {
    apply_batch_inner(jobs, opts, mp)
}

fn apply_batch_inner(
    jobs: &[BatchJob],
    opts: &BatchOptions,
    mp: &MultiProgress,
) -> Result<BatchReport, RomPatchError> {
    let started = Instant::now();

    // ---- duplicate-output guard (2026-12-03 audit) ----
    // Two jobs writing the same output would share one `<out>.part` staging
    // file and race the final rename — the loser's bytes get published under a
    // green check mark, and the last rename wins regardless of which job was
    // right. Refuse the whole run up front instead: `allow_overwrite` is about
    // replacing a file that already exists *before* the run, not about sibling
    // jobs fighting over one path.
    let mut seen_outputs = std::collections::HashSet::new();
    for job in jobs {
        if !seen_outputs.insert(job.output.clone()) {
            return Err(RomPatchError::Batch(format!(
                "duplicate output path {} — every job needs its own output",
                job.output.display()
            )));
        }
    }

    // ---- progress bars: created up front, in input order (see module docs) ----
    mp.set_alignment(MultiProgressAlignment::Top);

    let bars: Vec<ProgressBar> = jobs
        .iter()
        .map(|job| {
            let pb = ProgressBar::with_draw_target(None, ProgressDrawTarget::hidden());
            pb.set_style(spinner_style());
            pb.set_message(format!("{:<28}", truncate_label(&job.label())));
            // `with_finish(Abandon)`: never fabricate a full bar. indicatif's
            // default (AndLeave) forces pos = len on finish, which is what made
            // a skipped 0-byte job look like a 100 % success.
            pb.with_finish(ProgressFinish::Abandon)
        })
        .map(|pb| mp.add(pb))
        .collect();

    // The header is also our first draw, which is what guarantees every bar has
    // a rendered row before any job can retire one.
    if !mp.is_hidden() && !jobs.is_empty() {
        let _ = mp.println(format!(
            "rompatch batch: {} pair(s) · {} worker(s)",
            jobs.len(),
            worker_hint(opts.threads, jobs.len())
        ));
    }

    // ---- worker pool ----
    let pool = match opts.threads {
        Some(n) if n >= 1 => Some(
            rayon::ThreadPoolBuilder::new()
                .num_threads(n)
                .build()
                .map_err(|e| RomPatchError::Batch(format!("could not start worker pool: {e}")))?,
        ),
        _ => None,
    };
    let threads_used = worker_hint(opts.threads, jobs.len());

    let apply_opts = opts.apply.clone();
    let bars_ref: &[ProgressBar] = &bars;
    let verbose = opts.verbose;
    let job_opts = |job: &BatchJob| job_options(&apply_opts, job);

    let results: Vec<BatchResult> = std::thread::scope(|scope| {
        // One shared ticker thread animates every unfinished row. Doing it here
        // instead of `enable_steady_tick()` per bar bounds us to a single thread
        // no matter how many jobs the batch contains.
        //
        // The wait uses a condvar rather than `sleep()`: `thread::scope` joins
        // this thread before returning, and a blind sleep made *every* batch pay
        // a full interval of dead time at shutdown (measured: 121 ms total for
        // 15 ms of patching). Signalling the condvar ends the ticker at once.
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let _ticker = if opts.show_progress && opts.tick_interval >= Duration::from_millis(10) {
            let wake = wake.clone();
            let interval = opts.tick_interval;
            Some(scope.spawn(move || loop {
                let (lock, cvar) = &*wake;

                // Take a guard, decide whether to stop, then release it before
                // ticking so a concurrent `notify_all()` is never missed while we
                // are drawing.
                let stopping = {
                    let guard = lock.lock().unwrap();
                    let stopping = *guard;
                    drop(guard);
                    stopping
                };
                if stopping {
                    break;
                }

                for bar in bars_ref {
                    if !bar.is_finished() {
                        bar.tick();
                    }
                }

                // Wait up to `interval`, but return immediately on notify.
                let guard = lock.lock().unwrap();
                let (_guard, timeout) = cvar.wait_timeout(guard, interval).unwrap();
                if timeout.timed_out() {
                    drop(_guard);
                    continue;
                }
                break; // notified: shutting down
            }))
        } else {
            None
        };

        // A job closure must be Send + Sync; `bars` is only ever read here and
        // ProgressBar is already Arc-shared internally, so sharing it is safe.
        let out = match &pool {
            Some(p) => p.install(|| {
                jobs
                    .par_iter()
                    .enumerate()
                    .map(|(index, job)| run_job(index, job, &job_opts(job), &bars[index], verbose))
                    .collect::<Vec<BatchResult>>()
            }),
            None => jobs
                .par_iter()
                .enumerate()
                .map(|(index, job)| run_job(index, job, &job_opts(job), &bars[index], verbose))
                .collect::<Vec<BatchResult>>(),
        };

        // Wake the ticker instead of waiting for its sleep to expire.
        {
            let (locked, cvar) = &*wake;
            *locked.lock().unwrap() = true;
            cvar.notify_all();
        }
        out
    });

    // Every job already owns its final row state (set via abandon_with_message).
    // Dropping the driver's handles is what turns each row into a zombie, which
    // indicatif then draws one last time and freezes in place.
    drop(bars);

    let total_ms = started.elapsed().as_millis() as u64;
    Ok(BatchReport {
        results,
        total_ms,
        threads_used,
    })
}

/// One job: resolve the format, patch, publish-or-discard, and describe the row.
///
/// `verbose` gates step-line collection only — the job's behaviour is identical
/// either way (see [`BatchResult::steps`]).
fn run_job(
    index: usize,
    job: &BatchJob,
    opts: &ApplyOptions,
    bar: &ProgressBar,
    verbose: bool,
) -> BatchResult {
    let started = Instant::now();
    let label = format!("{:<28}", truncate_label(&job.label()));
    let mut steps: Vec<String> = Vec::new();
    // `push!` only allocates when verbose is on; a normal batch pays nothing.
    macro_rules! step {
        ($($arg:tt)*) => {
            if verbose {
                steps.push(format!($($arg)*));
            }
        };
    }

    // Pre-flight: name the file. A bare "No such file or directory (os error 2)"
    // in a results table is a riddle — a job has TWO paths, and the reader should
    // not have to guess which one is missing. Costs one stat per job on the happy
    // path, which is noise next to opening, decoding and hashing a ROM.
    if let Some(e) = preflight(job) {
        step!("{} ✗ {}", label, error_line(&e));
        finish_row(bar, text_style(), format!("{label} ✗ {}", error_line(&e)));
        return BatchResult {
            index,
            status: JobStatus::Failed,
            format: PatchFormat::Unknown,
            output_size: 0,
            elapsed_ms: started.elapsed().as_millis() as u64,
            source_verified: false,
            in_place: false,
            journal_recovered: false,
            error: Some(e),
            steps,
        };
    }

    // Format first: it decides which bar style the row deserves, and from 4d on it
    // must respect a batch-wide `--format` (see `resolve_format`). Without the flag
    // this is exactly the Phase 3 detection: magic in, format out, Unknown → failure.
    let format = match crate::resolve_format(&job.patch, opts.force_format) {
        Ok(f) => f,
        Err(e) => {
            step!("{} ✗ {}", label, error_line(&e));
            finish_row(bar, text_style(), format!("{label} ✗ {}", error_line(&e)));
            return BatchResult {
                index,
                status: JobStatus::Failed,
                // The forced format is reported only when it was *accepted* by the
                // magic; a FormatMismatch reports Unknown, because "which engine ran"
                // has no answer — none was allowed to run.
                format: PatchFormat::Unknown,
                output_size: 0,
                elapsed_ms: started.elapsed().as_millis() as u64,
                source_verified: false,
                // Format resolution failed before apply_inner ever ran, so nothing was
                // patched in place and no journal was touched.
                in_place: false,
                journal_recovered: false,
                error: Some(e),
                steps,
            };
        }
    };
    step!(
        "{} · format {}{}",
        label,
        format.name(),
        if opts.force_format.is_some() {
            " (forced)"
        } else {
            ""
        }
    );

    match crate::apply_inner(&job.source, &job.patch, &job.output, opts, Some(bar)) {
        Ok(report) => {
            let status = if report.skipped {
                JobStatus::Skipped
            } else {
                JobStatus::Applied
            };
            // An in-place job has to say so: its "output" is the source itself,
            // so a row that only prints the output path would be misleading.
            let where_ = if report.in_place { " in place" } else { "" };
            let note = match status {
                JobStatus::Applied => format!(
                    "{label} ✓ {:>6}  {}{where_}",
                    human_bytes(report.output_size),
                    report.format.name()
                ),
                // Skipped: the source already IS the patched ROM, so no output
                // was written and the bar must show nothing, not a full bar.
                JobStatus::Skipped => {
                    bar.unset_length();
                    format!("{label} ⊘ already patched")
                }
                JobStatus::Failed => unreachable!("apply_inner never returns Ok(Failed)"),
            };
            let style = if status == JobStatus::Applied && bar.length().is_some() {
                bar_style()
            } else {
                text_style()
            };
            finish_row(bar, style, note);

            if report.journal_recovered {
                step!("{} · healed an in-place journal before patching", label);
            }
            match status {
                JobStatus::Applied => step!(
                    "{} · published {}{} in {} ms",
                    label,
                    human_bytes(report.output_size),
                    if report.in_place { " (in place)" } else { "" },
                    report.elapsed_ms
                ),
                JobStatus::Skipped => step!("{} · skipped — source already matches the target", label),
                JobStatus::Failed => unreachable!("apply_inner never returns Ok(Failed)"),
            }

            BatchResult {
                index,
                status,
                format: report.format,
                output_size: report.output_size,
                elapsed_ms: started.elapsed().as_millis() as u64,
                source_verified: report.source_verified,
                in_place: report.in_place,
                journal_recovered: report.journal_recovered,
                error: None,
                steps,
            }
        }
        Err(e) => {
            // apply_inner already rolled back any partial output. A failed job can
            // still have healed a journal on its way in (a repaired source is good
            // news even when the patch itself was wrong), but apply_inner only
            // reports that on success — so the honest value here is `false`, not a
            // guess.
            step!("{} ✗ {}", label, error_line(&e));
            finish_row(bar, text_style(), format!("{label} ✗ {}", error_line(&e)));
            BatchResult {
                index,
                status: JobStatus::Failed,
                format,
                output_size: 0,
                elapsed_ms: started.elapsed().as_millis() as u64,
                source_verified: false,
                in_place: false,
                journal_recovered: false,
                error: Some(e),
                steps,
            }
        }
    }
}

/// Check the two input paths exist, with an error that says *which one*.
fn preflight(job: &BatchJob) -> Option<RomPatchError> {
    use std::io::ErrorKind;

    for (what, path) in [("source", &job.source), ("patch", &job.patch)] {
        if let Err(e) = std::fs::metadata(path) {
            let msg = if e.kind() == ErrorKind::NotFound {
                format!("{what} file not found: {}", path.display())
            } else {
                format!("{what} {} cannot be read: {e}", path.display())
            };
            return Some(RomPatchError::Io(std::io::Error::new(e.kind(), msg)));
        }
    }
    None
}

/// Set a row's final look. `abandon_with_message` keeps the honest position
/// (whatever was actually written) instead of snapping it to the length.
fn finish_row(bar: &ProgressBar, style: ProgressStyle, message: String) {
    bar.set_style(style);
    bar.abandon_with_message(message);
}

/// Rows are one line each; a multi-line error would break the table.
fn error_line(e: &RomPatchError) -> String {
    let s = e.to_string().replace(['\n', '\r'], " ");
    truncate_label(&s)
}

fn truncate_label(s: &str) -> String {
    const MAX: usize = 56;
    // char-based truncation keeps multi-byte names valid (no split code points)
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= MAX {
        s.to_string()
    } else {
        let mut out: String = chars[..MAX].iter().collect();
        out.push('…');
        out
    }
}

/// Per-job options: the batch-wide settings plus this job's manifest hashes.
///
/// WHY per-job and not global: hashes are facts about *files*, and a batch mixes
/// files. `--no-verify` stays global by construction — `verify` is copied from
/// the batch options and never overridden here.
fn job_options(base: &ApplyOptions, job: &BatchJob) -> ApplyOptions {
    ApplyOptions {
        expect_before: job.expect_before.clone().or_else(|| base.expect_before.clone()),
        expect_after: job.expect_after.clone().or_else(|| base.expect_after.clone()),
        ..base.clone()
    }
}

fn worker_hint(threads: Option<usize>, jobs: usize) -> usize {
    let pool = threads.unwrap_or_else(rayon::current_num_threads);
    pool.min(jobs.max(1))
}


