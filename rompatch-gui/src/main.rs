//! rompatch-gui: Slint frontend for the rompatch engine.
//!
//! Thin wrapper over the `rompatch` library crate — no logic duplication.
//! Two tabs: **Apply** calls `apply_with_options()` (the format is detected
//! from the patch's magic bytes, exactly like the CLI), and **Create** calls
//! `create()` (the one place where picking a format means something).

use rompatch::archive::{self, EntryRole};
use rompatch::xdelta::XdeltaError;
use rompatch::{detect_format, ApplyOptions, PatchFormat, RomPatchError};
use slint::PlatformError;
use slint::SharedString;
use std::path::{Path, PathBuf};
use std::time::Instant;

slint::include_modules!();

// ── Small helpers ───────────────────────────────────────────────────────

/// Append a line to the log panel. UI thread only.
fn log_line(window: &MainWindow, msg: impl AsRef<str>) {
    let msg = msg.as_ref();
    let current = window.get_log_text().to_string();
    let new_log = if current.is_empty() {
        msg.to_string()
    } else {
        format!("{}\n{}", current, msg)
    };
    window.set_log_text(new_log.into());
}

/// Format bytes as a human-readable string (e.g. "1.2 MB").
fn human_bytes(bytes: u64) -> String {
    rompatch::human_bytes(bytes)
}

/// Compute SHA-256 of a file using the rompatch library.
fn sha256_file(path: &Path) -> Result<String, String> {
    rompatch::xdelta::hash_file(path).map_err(|e| e.to_string())
}

fn file_size_text(path: &str) -> String {
    std::fs::metadata(Path::new(path))
        .map(|m| human_bytes(m.len()))
        .unwrap_or_else(|_| "N/A".to_string())
}

/// `<stem><suffix>.<ext>` (extension taken from `file` unless `ext` is given),
/// or `<stem><suffix>` when there is no extension at all.
fn sibling_name(file: &Path, suffix: &str, ext: Option<&str>) -> String {
    let stem = file.file_stem().unwrap_or_default().to_string_lossy();
    let ext = ext
        .map(str::to_string)
        .or_else(|| file.extension().map(|e| e.to_string_lossy().to_string()));
    match ext {
        Some(e) if !e.is_empty() => format!("{}{}.{}", stem, suffix, e),
        _ => format!("{}{}", stem, suffix),
    }
}

/// Where a job writes: the default name next to `anchor`, or inside the chosen
/// folder, or the typed file path as-is.
fn resolve_output(anchor: &str, output: &str, default_name: &str) -> PathBuf {
    if output.is_empty() {
        let dir = Path::new(anchor).parent().unwrap_or_else(|| Path::new("."));
        dir.join(default_name)
    } else if Path::new(output).is_dir() {
        Path::new(output).join(default_name)
    } else {
        PathBuf::from(output)
    }
}

/// Default Apply output name: `<stem> (patched).<ext>`, where `<ext>` is `zip`
/// when zipping the result, else the ROM's own extension, which for a zipped ROM
/// is the extension of the file *inside* the zip.
fn default_apply_name(rom: &str, zip_output: bool) -> String {
    let rom_path = Path::new(rom);
    if zip_output {
        return sibling_name(rom_path, " (patched)", Some("zip"));
    }
    if archive::is_zip(rom_path) {
        if let Ok(entry) = archive::select_entry(rom_path, EntryRole::Rom) {
            let ext = Path::new(&entry.name)
                .extension()
                .map(|e| e.to_string_lossy().to_string());
            return sibling_name(rom_path, " (patched)", Some(ext.as_deref().unwrap_or("")));
        }
    }
    sibling_name(rom_path, " (patched)", None)
}

/// Format token from the Create tab → engine format + patch file extension.
fn create_format(token: &str) -> (PatchFormat, &'static str) {
    match token {
        "ips" => (PatchFormat::Ips, "ips"),
        "xdelta3" => (PatchFormat::Xdelta3, "xd3"),
        _ => (PatchFormat::Bps, "bps"),
    }
}

// ── Sidebar (worker-thread hashing) ─────────────────────────────────────

/// Which sidebar entry a path belongs to.
#[derive(Clone, Copy)]
enum Slot {
    Rom,
    Patch,
    Target,
}

impl Slot {
    fn current_path(self, w: &MainWindow) -> SharedString {
        match self {
            Slot::Rom => w.get_rom_path(),
            Slot::Patch => w.get_patch_path(),
            Slot::Target => w.get_target_path(),
        }
    }

    fn set_info(self, w: &MainWindow, text: SharedString) {
        match self {
            Slot::Rom => w.set_rom_info(text),
            Slot::Patch => w.set_patch_info(text),
            Slot::Target => w.set_target_info(text),
        }
    }
}

/// Size, CRC-32 and SHA-256 of a ROM. Runs on a worker thread (hashing is slow).
/// For a `.zip` it describes the ROM inside it, which is what gets patched.
fn rom_info_text(rom_path: &str) -> String {
    let path = Path::new(rom_path);
    if archive::is_zip(path) {
        return match archive::select_entry(path, EntryRole::Rom) {
            Ok(entry) => {
                let sha = archive::entry_sha256(path, EntryRole::Rom)
                    .unwrap_or_else(|e| format!("N/A ({e})"));
                format!(
                    "In archive: {}\nSize: {}\nCRC-32: {:08X}\nSHA-256: {}",
                    entry.name,
                    human_bytes(entry.size),
                    entry.crc32,
                    sha
                )
            }
            Err(e) => format!("⚠️ {}", e),
        };
    }
    let sha = sha256_file(path).unwrap_or_else(|_| "N/A".to_string());
    // CRC-32 first: it's the checksum BPS uses and what ROM databases list.
    let crc = rompatch::bps::file_crc32(path)
        .map(|c| format!("{:08X}", c))
        .unwrap_or_else(|_| "N/A".to_string());
    format!("Size: {}\nCRC-32: {}\nSHA-256: {}", file_size_text(rom_path), crc, sha)
}

/// Format, size and SHA-256 of a patch. Runs on a worker thread.
fn patch_info_text(patch_path: &str) -> String {
    let path = Path::new(patch_path);
    if archive::is_zip(path) {
        let entry = match archive::select_entry(path, EntryRole::Patch) {
            Ok(entry) => entry,
            Err(e) => return format!("⚠️ {}", e),
        };
        let format = detect_format(path)
            .map(|f| f.name().to_string())
            .unwrap_or_else(|_| "Unknown".to_string());
        let hash = archive::entry_sha256(path, EntryRole::Patch).unwrap_or_else(|_| "N/A".to_string());
        return format!(
            "In archive: {}\nFormat: {}\nSize: {}\nSHA-256: {}",
            entry.name,
            format,
            human_bytes(entry.size),
            hash
        );
    }
    let format = detect_format(path)
        .map(|f| f.name().to_string())
        .unwrap_or_else(|_| "Unknown".to_string());
    let hash = sha256_file(path).unwrap_or_else(|_| "N/A".to_string());
    format!("Format: {}\nSize: {}\nSHA-256: {}", format, file_size_text(patch_path), hash)
}

/// Pre-flight verdict for the current ROM + patch pair (Apply tab).
///
/// BPS stores the source CRC32 in its footer, so we can check it for real.
/// IPS and xdelta3 carry no source hash, so the honest answer is "can't say".
fn verdict_text(rom: &str, patch: &str) -> String {
    if rom.is_empty() || patch.is_empty() {
        return String::new();
    }
    let patch_path = Path::new(patch);
    match detect_format(patch_path) {
        Ok(PatchFormat::Bps) => {}
        Ok(_) => {
            return "ℹ️ No source hash in this format, so the ROM can't be checked before patching.".to_string()
        }
        Err(e) => return format!("⚠️ Can't use this patch\n{}", patch_problem(&e)),
    }
    let expected = match rompatch::bps::expected_source_crc(patch_path) {
        Ok(Some(crc)) => crc,
        _ => return "ℹ️ Couldn't read the expected hash from this patch.".to_string(),
    };
    // For a zipped ROM this is the CRC the zip's directory records for it:
    // instant, and re-checked by the zip reader when the ROM is extracted.
    match archive::rom_crc32(Path::new(rom)) {
        Ok(actual) if actual == expected => {
            format!("✅ Hash Matches\nROM CRC32 {:08X} is what this patch expects.", actual)
        }
        Ok(actual) => format!(
            "⚠️ Hash Mismatch\nPatch expects CRC32 {:08X}, ROM is {:08X}.\nPatching will be refused by the BPS engine.",
            expected, actual
        ),
        Err(e) => format!("ℹ️ Couldn't hash the ROM: {}", e),
    }
}

/// Plain-language reason a patch can't be used.
fn patch_problem(e: &RomPatchError) -> String {
    match e {
        RomPatchError::UnsupportedFormat => {
            "It isn't a BPS, IPS or xdelta3 patch (the first bytes don't match any of them).".to_string()
        }
        other => other.to_string(),
    }
}

/// Recompute the verdict on a worker thread. Dropped if either path changed
/// while we were hashing, so a stale verdict never shows.
fn spawn_verdict_update(weak: slint::Weak<MainWindow>) {
    let Some(window) = weak.upgrade() else { return };
    let rom = window.get_rom_path().to_string();
    let patch = window.get_patch_path().to_string();
    std::thread::spawn(move || {
        let text = verdict_text(&rom, &patch);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(window) = weak.upgrade() else { return };
            if window.get_rom_path().as_str() != rom || window.get_patch_path().as_str() != patch {
                return; // stale
            }
            window.set_verdict(text.into());
        });
    });
}

/// Compute a sidebar entry off the UI thread, then hand the result back to
/// the event loop. The result is dropped if the path changed while we worked,
/// so a slow hash of an old file can't overwrite a newer one.
fn spawn_sidebar_update(weak: slint::Weak<MainWindow>, path: String, slot: Slot) {
    std::thread::spawn(move || {
        let text = match slot {
            Slot::Patch => patch_info_text(&path),
            Slot::Rom | Slot::Target => rom_info_text(&path),
        };
        let _ = slint::invoke_from_event_loop(move || {
            let Some(window) = weak.upgrade() else { return };
            if slot.current_path(&window).as_str() != path.as_str() {
                return; // stale result
            }
            slot.set_info(&window, text.into());
        });
    });
}

fn inspect(weak: &slint::Weak<MainWindow>, path: SharedString, slot: Slot) {
    let path = path.to_string();
    // Zip in, zip out by default: someone who keeps a zipped set most likely
    // wants the patched ROM zipped too. The checkbox stays theirs to change.
    if matches!(slot, Slot::Rom) && archive::is_zip(Path::new(&path)) {
        if let Some(w) = weak.upgrade() {
            w.set_zip_output(true);
        }
    }
    if path.is_empty() {
        if let Some(w) = weak.upgrade() {
            slot.set_info(&w, SharedString::new());
        }
    } else {
        spawn_sidebar_update(weak.clone(), path, slot);
    }
    if !matches!(slot, Slot::Target) {
        spawn_verdict_update(weak.clone());
    }
}

// ── Worker → UI messaging ───────────────────────────────────────────────

/// Append a log line from a worker thread.
fn post_log(weak: &slint::Weak<MainWindow>, msg: impl Into<String>) {
    let msg = msg.into();
    let weak = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(window) = weak.upgrade() {
            log_line(&window, msg);
        }
    });
}

/// Mark the job finished from a worker thread. On failure the log opens, since
/// it is hidden by default and is where the error text lives.
fn post_done(weak: &slint::Weak<MainWindow>, success: bool) {
    let weak = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(window) = weak.upgrade() {
            window.set_busy(false);
            window.set_progress_value(if success { 1.0 } else { 0.0 });
            if !success {
                window.set_log_visible(true);
            }
        }
    });
}

/// Show a one-button warning dialog. Called from a worker thread on purpose:
/// rfd's Linux backend (xdg-portal, falling back to zenity) blocks only the
/// caller, so the window keeps repainting while the dialog is open.
fn show_warning(title: &str, message: &str) {
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(message)
        .set_level(rfd::MessageLevel::Warning)
        .set_buttons(rfd::MessageButtons::Ok)
        .show();
}

// ── Apply ───────────────────────────────────────────────────────────────

/// A plain-language explanation for the errors that mean "this ROM is not the
/// one the patch was made for". `None` for every other error.
///
/// There is deliberately no "Apply anyway": none of these checks can be waived.
/// BPS's source CRC is enforced again by the flips decoder (pinned by
/// `test_bps_decoder_floor_refuses_a_forged_footer`), and xdelta3's checksums
/// are always on in the engine (`verify_checksums: true`), whatever "Skip
/// verification" says. A retry button would only fail a second time.
fn wrong_rom_explanation(error: &RomPatchError) -> Option<String> {
    const CAUSES: &str = "Common causes:\n\
        • a different region or revision of the game\n\
        • the ROM is already patched\n\
        • the dump has a copier header (e.g. SNES .smc with 512 extra bytes)";
    let text = match error {
        RomPatchError::SourceCrcMismatch { expected, computed } => format!(
            "This ROM isn't the one the patch was made for.\n\n\
             Patch expects CRC32: {:08X}\n\
             This ROM is CRC32:   {:08X}\n\n{}\n\n\
             Nothing was written.",
            expected, computed, CAUSES
        ),
        RomPatchError::Flips(flips::Error::ToOutput) => "This ROM already looks patched: it matches the \
             patch's output, not its input.\n\nNothing was written."
            .to_string(),
        RomPatchError::Flips(flips::Error::NotThis) | RomPatchError::SourceMismatch => format!(
            "This ROM isn't the one the patch was made for.\n\n{}\n\nNothing was written.",
            CAUSES
        ),
        RomPatchError::Xdelta(XdeltaError::TargetChecksumMismatch { expected, actual }) => format!(
            "The patched result failed the patch's own checksum \
             (expected {:08X}, got {:08X}), so it was thrown away.\n\n\
             This almost always means the ROM isn't the one the patch was made for.\n\n{}\n\n\
             Nothing was written.",
            expected, actual, CAUSES
        ),
        RomPatchError::HashMismatch { phase, expected, actual } => format!(
            "The {} SHA-256 doesn't match.\n\nExpected: {}\nActual:   {}\n\nNothing was written.",
            phase, expected, actual
        ),
        RomPatchError::Xdelta(XdeltaError::FileChecksumMismatch { phase, algo, expected, actual }) => {
            format!(
                "The {} {} doesn't match.\n\nExpected: {}\nActual:   {}\n\nNothing was written.",
                phase, algo, expected, actual
            )
        }
        _ => return None,
    };
    Some(text)
}

/// The whole apply job, run on a worker thread. Never touches the window
/// directly: every UI change goes through `post_log` / `post_done`.
fn run_apply_job(weak: slint::Weak<MainWindow>, rom: String, patch: String, out: PathBuf, opts: ApplyOptions) {
    let start = Instant::now();
    match rompatch::apply_with_options(Path::new(&rom), Path::new(&patch), &out, &opts) {
        Ok(report) => {
            let mut lines = vec![
                "✅ Patch applied successfully!".to_string(),
                String::new(),
                format!("Format: {}", report.format.name()),
            ];
            if let Some(entry) = &report.source_entry {
                lines.push(format!("ROM from archive: {}", entry));
            }
            if let Some(entry) = &report.patch_entry {
                lines.push(format!("Patch from archive: {}", entry));
            }
            match report.archive_size {
                Some(zip_size) => lines.push(format!(
                    "Output: {} ({} ROM, {} zipped)",
                    out.display(),
                    human_bytes(report.output_size),
                    human_bytes(zip_size)
                )),
                None => lines.push(format!("Output: {} ({} bytes)", out.display(), report.output_size)),
            }
            lines.push(format!("Time: {} ms", start.elapsed().as_millis()));
            lines.push(format!("Verified: {}", report.source_verified));
            post_log(&weak, lines.join("\n"));
            post_done(&weak, true);
        }
        Err(e) => {
            if matches!(e, RomPatchError::UnsupportedFormat) {
                post_log(&weak, format!("❌ Error: {}: {}", patch, patch_problem(&e)));
            } else {
                post_log(&weak, format!("❌ Error: {}", e));
            }
            if let Some(explanation) = wrong_rom_explanation(&e) {
                post_log(&weak, explanation.clone());
                post_done(&weak, false);
                show_warning("Wrong ROM for this patch", &explanation);
            } else {
                post_done(&weak, false);
            }
        }
    }
}

// ── Create ──────────────────────────────────────────────────────────────

/// The whole create job, run on a worker thread.
fn run_create_job(
    weak: slint::Weak<MainWindow>,
    source: String,
    target: String,
    out: PathBuf,
    format: PatchFormat,
) {
    let start = Instant::now();
    match rompatch::create(Path::new(&source), Path::new(&target), &out, format) {
        Ok(report) => {
            post_log(&weak, format!(
                "✅ Patch created!\n\n\
                 Format: {}\n\
                 Patch: {} ({})\n\
                 Original: {} · Modified: {}\n\
                 Time: {} ms",
                format.name(),
                out.display(),
                human_bytes(report.patch_size),
                human_bytes(report.source_size),
                human_bytes(report.target_size),
                start.elapsed().as_millis(),
            ));
            post_done(&weak, true);
        }
        Err(e) => {
            let hint = match &e {
                RomPatchError::Flips(flips::Error::Identical) => {
                    Some("The original and modified ROMs are identical, so there is nothing to patch.")
                }
                _ => None,
            };
            post_log(&weak, format!("❌ Error: {}", e));
            if let Some(hint) = hint {
                post_log(&weak, hint);
            }
            post_done(&weak, false);
        }
    }
}

// ── main ────────────────────────────────────────────────────────────────

fn main() -> Result<(), PlatformError> {
    let window = MainWindow::new()?;

    // ── File dialogs (rfd) ───────────────────────────────────────────
    // Returns "" on cancel; the .slint side keeps the old value in that case.
    window.global::<FileDialogApi>().on_pick_file(|kind: SharedString| {
        let kind = kind.to_string();
        let rom_exts = [
            "sfc", "smc", "nes", "fds", "bin", "md", "gen", "smd", "gb", "gbc", "gba", "sms",
            "gg", "pce", "n64", "z64", "v64", "nds", "iso", "zip",
        ];
        let patch_exts = ["bps", "ips", "xd3", "xdelta", "xdelta3", "vcdiff", "zip"];

        let (title, filter): (&str, Option<(&str, &[&str])>) = match kind.as_str() {
            "rom" => ("Select ROM", Some(("ROM files", &rom_exts))),
            "target" => ("Select Modified ROM", Some(("ROM files", &rom_exts))),
            "patch" => ("Select Patch", Some(("Patch files", &patch_exts))),
            _ => ("Choose Output Folder", None),
        };

        let mut dialog = rfd::FileDialog::new().set_title(title);
        if let Some((name, exts)) = filter {
            dialog = dialog.add_filter(name, exts);
        }
        // "All Files" as a fallback so an unusual extension is still pickable.
        dialog = dialog.add_filter("All Files", &["*"]);

        let picked = if kind == "output" { dialog.pick_folder() } else { dialog.pick_file() };
        picked.map(|p| p.to_string_lossy().to_string()).unwrap_or_default().into()
    });

    // ── Sidebar inspection (triggered by Slint `changed` handlers) ──
    let api = window.global::<PatchApi>();
    api.on_inspect_rom({
        let weak = window.as_weak();
        move |path| inspect(&weak, path, Slot::Rom)
    });
    api.on_inspect_patch({
        let weak = window.as_weak();
        move |path| inspect(&weak, path, Slot::Patch)
    });
    api.on_inspect_target({
        let weak = window.as_weak();
        move |path| inspect(&weak, path, Slot::Target)
    });

    // ── Apply ────────────────────────────────────────────────────────
    //
    // The handler runs on the UI thread, so it only does cheap work: resolve
    // the output path, reset the panel, flip `busy`, and hand the job to a
    // worker thread.
    api.on_apply_patch({
        let weak = window.as_weak();
        move |rom, patch, output, verify| {
            let Some(window) = weak.upgrade() else { return };
            if window.get_busy() {
                return; // one job at a time
            }
            let (rom, patch) = (rom.to_string(), patch.to_string());
            let out = resolve_output(&rom, &output, &default_apply_name(&rom, window.get_zip_output()));

            window.set_log_text(SharedString::new());
            window.set_progress_value(0.0);
            window.set_busy(true);
            log_line(&window, if verify { "🔍 Verification enabled" } else { "⚡ Verification disabled" });
            log_line(&window, format!("   ROM:    {} ({})", rom, file_size_text(&rom)));
            log_line(&window, format!("   Patch:  {} ({})", patch, file_size_text(&patch)));
            log_line(&window, format!("   Output: {}", out.display()));
            log_line(&window, "⏳ Patching...");

            // No `expect_before`: hashing the ROM and then "expecting" that same
            // hash always matches. The real source checks are the format's own.
            let opts = ApplyOptions {
                verify,
                idempotent_skip: false,
                expect_before: None,
                expect_after: None,
                in_place: false,
                force_format: None,
                allow_overwrite: false,
            };
            let weak = window.as_weak();
            std::thread::spawn(move || run_apply_job(weak, rom, patch, out, opts));
        }
    });

    // ── Create ───────────────────────────────────────────────────────
    api.on_create_patch({
        let weak = window.as_weak();
        move |source, target, output, format_token| {
            let Some(window) = weak.upgrade() else { return };
            if window.get_busy() {
                return;
            }
            let (source, target) = (source.to_string(), target.to_string());
            let (format, ext) = create_format(format_token.as_str());
            let out = resolve_output(&target, &output, &sibling_name(Path::new(&target), "", Some(ext)));

            window.set_log_text(SharedString::new());
            window.set_progress_value(0.0);
            log_line(&window, format!("   Original: {} ({})", source, file_size_text(&source)));
            log_line(&window, format!("   Modified: {} ({})", target, file_size_text(&target)));
            log_line(&window, format!("   Patch:    {} ({})", out.display(), format.name()));

            // The engine's `create()` replaces an existing file without asking
            // (apply refuses; create has no such guard yet). Refuse here so a
            // patch someone downloaded or made earlier is never clobbered.
            if out.exists() {
                log_line(&window, format!(
                    "❌ {} already exists; refusing to overwrite. Delete it or pick another output.",
                    out.display()
                ));
                window.set_log_visible(true);
                return;
            }

            // IPS offsets are 3 bytes, so nothing past 16 MiB is addressable.
            // flips reports that case as "memory allocation failed", which sends
            // people hunting for a RAM problem; say what is actually wrong.
            const IPS_LIMIT: u64 = 16 << 20;
            let size = |p: &str| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            if format == PatchFormat::Ips && size(&source).max(size(&target)) > IPS_LIMIT {
                log_line(&window, "❌ IPS can't address data past 16 MiB, and one of these ROMs is larger. Use BPS or xdelta3.");
                window.set_log_visible(true);
                return;
            }

            window.set_busy(true);
            log_line(&window, "⏳ Creating patch...");
            let weak = window.as_weak();
            std::thread::spawn(move || run_create_job(weak, source, target, out, format));
        }
    });

    window.run()
}
