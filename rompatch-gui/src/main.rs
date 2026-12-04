//! rompatch-gui: Slint frontend for the rompatch engine.
//!
//! Thin wrapper over the `rompatch` library crate — no logic duplication.
//! The GUI calls `apply_with_options()` directly, exactly like the CLI does.

use slint::PlatformError;
use slint::SharedString;
use std::path::Path;
use rompatch::{ApplyOptions, detect_format};
use std::time::Instant;

slint::include_modules!();

/// Append a line to the log panel, keeping it in the UI thread.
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

/// Extract the expected and actual hashes from a hash mismatch error.
fn extract_hash_mismatch(error: &rompatch::RomPatchError) -> Option<(String, String, String)> {
    match error {
        rompatch::RomPatchError::HashMismatch { phase, expected, actual } => {
            Some((phase.to_string(), expected.clone(), actual.clone()))
        }
        rompatch::RomPatchError::Xdelta(rompatch::xdelta::XdeltaError::FileChecksumMismatch { phase, algo, expected, actual }) => {
            Some((format!("{} ({})", phase, algo), expected.clone(), actual.clone()))
        }
        _ => None,
    }
}

/// Build the ROM sidebar text. Runs on a worker thread (hashing is slow).
fn rom_info_text(rom_path: &str) -> String {
    let path = Path::new(rom_path);
    let size = std::fs::metadata(path)
        .map(|m| human_bytes(m.len()))
        .unwrap_or_else(|_| "N/A".to_string());
    let sha = sha256_file(path).unwrap_or_else(|_| "N/A".to_string());
    // CRC-32 first: it's the checksum BPS uses and what ROM databases list.
    let crc = rompatch::bps::file_crc32(path)
        .map(|c| format!("{:08X}", c))
        .unwrap_or_else(|_| "N/A".to_string());
    format!("Size: {}\nCRC-32: {}\nSHA-256: {}", size, crc, sha)
}

/// Build the patch sidebar text. Runs on a worker thread.
fn patch_info_text(patch_path: &str) -> String {
    let path = Path::new(patch_path);
    let format = detect_format(path)
        .map(|f| f.name().to_string())
        .unwrap_or_else(|_| "Unknown".to_string());
    let size = std::fs::metadata(path)
        .map(|m| human_bytes(m.len()))
        .unwrap_or_else(|_| "N/A".to_string());
    let hash = sha256_file(path).unwrap_or_else(|_| "N/A".to_string());
    format!("Format: {}\nSize: {}\nSHA-256: {}", format, size, hash)
}

/// Pre-flight verdict for the current ROM + patch pair.
///
/// BPS stores the source CRC32 in its footer, so we can check it for real.
/// IPS and xdelta3 carry no source hash, so the honest answer is "can't say".
fn verdict_text(rom: &str, patch: &str) -> String {
    if rom.is_empty() || patch.is_empty() {
        return String::new();
    }
    let patch_path = Path::new(patch);
    let format = detect_format(patch_path);
    if !matches!(format, Ok(rompatch::PatchFormat::Bps)) {
        return "ℹ️ No source hash in this format, so the ROM can't be checked before patching.".to_string();
    }
    let expected = match rompatch::bps::expected_source_crc(patch_path) {
        Ok(Some(crc)) => crc,
        _ => return "ℹ️ Couldn't read the expected hash from this patch.".to_string(),
    };
    match rompatch::bps::file_crc32(Path::new(rom)) {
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
fn spawn_sidebar_update(weak: slint::Weak<MainWindow>, path: String, is_rom: bool) {
    std::thread::spawn(move || {
        let text = if is_rom { rom_info_text(&path) } else { patch_info_text(&path) };
        let _ = slint::invoke_from_event_loop(move || {
            let Some(window) = weak.upgrade() else { return };
            let current = if is_rom { window.get_rom_path() } else { window.get_patch_path() };
            if current.as_str() != path.as_str() {
                return; // stale result
            }
            if is_rom {
                window.set_rom_info(text.into());
            } else {
                window.set_patch_info(text.into());
            }
        });
    });
}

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

/// Mark the job finished from a worker thread.
fn post_done(weak: &slint::Weak<MainWindow>, success: bool) {
    let weak = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(window) = weak.upgrade() {
            window.set_busy(false);
            window.set_progress_value(if success { 1.0 } else { 0.0 });
        }
    });
}

fn file_size_text(path: &str) -> String {
    std::fs::metadata(Path::new(path))
        .map(|m| human_bytes(m.len()))
        .unwrap_or_else(|_| "N/A".to_string())
}

/// Where the patched file goes: `<stem> (patched).<ext>` next to the ROM, or
/// inside the chosen folder, or the typed file path as-is.
fn resolve_output_path(rom: &str, output: &str) -> String {
    let rom_path = Path::new(rom);
    let default_name = || {
        let stem = rom_path.file_stem().unwrap_or_default().to_string_lossy();
        let ext = rom_path.extension().unwrap_or_default().to_string_lossy();
        format!("{} (patched).{}", stem, ext)
    };
    if output.is_empty() {
        let dir = rom_path.parent().unwrap_or_else(|| Path::new("."));
        dir.join(default_name()).to_string_lossy().to_string()
    } else if Path::new(output).is_dir() {
        Path::new(output).join(default_name()).to_string_lossy().to_string()
    } else {
        output.to_string()
    }
}

/// The whole apply job, run on a worker thread. Never touches the window
/// directly: every UI change goes through `post_log` / `post_done`.
fn run_apply_job(
    weak: slint::Weak<MainWindow>,
    rom: String,
    patch: String,
    out_path: String,
    opts: ApplyOptions,
) {
    let (rom_p, patch_p, out_p) = (Path::new(&rom), Path::new(&patch), Path::new(&out_path));
    let start = Instant::now();

    match rompatch::apply_with_options(rom_p, patch_p, out_p, &opts) {
        Ok(report) => {
            post_log(&weak, format!(
                "✅ Patch applied successfully!\n\n\
                 Format: {}\n\
                 Output: {} ({} bytes)\n\
                 Time: {} ms\n\
                 Verified: {}\n\
                 In-place: {}",
                report.format.name(),
                out_path,
                report.output_size,
                start.elapsed().as_millis(),
                report.source_verified,
                report.in_place,
            ));
            post_done(&weak, true);
        }
        Err(e) => {
            post_log(&weak, format!("❌ Error: {}", e));
            let Some((phase, expected, actual)) = extract_hash_mismatch(&e) else {
                post_done(&weak, false);
                return;
            };

            let message = format!(
                "⚠️  ROM Hash Mismatch\n\n\
                 The {} hash doesn't match the patch's expected hash.\n\n\
                 Expected: {}\n\
                 Actual:   {}\n\n\
                 This often happens when:\n\
                 • The ROM is already patched\n\
                 • The patch was made for a different region\n\
                 • The ROM is from a different source\n\n\
                 Apply the patch anyway?",
                phase, expected, actual
            );
            post_log(&weak, message.clone());

            // Shown from this worker thread on purpose: rfd's Linux backend
            // (xdg-portal, falling back to zenity) blocks only the caller, so
            // the window keeps repainting while the question is open.
            let response = rfd::MessageDialog::new()
                .set_title("ROM Hash Mismatch")
                .set_description(&message)
                .set_buttons(rfd::MessageButtons::YesNo)
                .show();
            if response != rfd::MessageDialogResult::Yes {
                post_log(&weak, "❌ Patch application cancelled.");
                post_done(&weak, false);
                return;
            }

            post_log(&weak, "🔓 Verification skipped — applying patch anyway...");
            let retry_opts = ApplyOptions { verify: false, expect_before: None, ..opts };
            let retry_start = Instant::now();
            match rompatch::apply_with_options(rom_p, patch_p, out_p, &retry_opts) {
                Ok(report) => {
                    post_log(&weak, format!(
                        "✅ Patch applied (verification skipped)!\n\n\
                         Format: {}\n\
                         Output: {} ({} bytes)\n\
                         Time: {} ms",
                        report.format.name(),
                        out_path,
                        report.output_size,
                        retry_start.elapsed().as_millis(),
                    ));
                    post_done(&weak, true);
                }
                Err(e) => {
                    post_log(&weak, format!("❌ Error: {}", e));
                    post_done(&weak, false);
                }
            }
        }
    }
}

fn main() -> Result<(), PlatformError> {
    let window = MainWindow::new()?;

    // ── File dialog API (using rfd crate) ────────────────────────────
    window.global::<FileDialogApi>().on_pick_file(|kind: SharedString| {
        let kind = kind.to_string();
        let title = if kind == "output" { "Choose Output Folder" } else { "Select File" };

        let exts: Vec<&str> = match kind.as_str() {
            "rom" => vec![
                // SNES
                "sfc", "smc", "sfc.xz", "smc.xz",
                // NES
                "nes", "fds", "nes.xz", "fds.xz",
                // MD/Genesis
                "bin", "cue", "chd", "md",
                // GB
                "gb", "gb.xz",
                // GBC
                "gbc", "gbc.xz",
                // GBA
                "gba", "gba.xz",
                // Master System
                "sms", "sms.xz",
                // Other common formats
                "iso", "zip", "7z",
            ],
            "patch" => vec!["bps", "ips", "xd3", "xdelta3"],
            _ => vec![],
        };

        let mut dialog = rfd::FileDialog::new().set_title(title);
        
        if !exts.is_empty() {
            // Add specific filter first
            dialog = dialog.add_filter(&format!("{} files", kind.to_uppercase()), &exts);
            // Add "All Files" as fallback so the dialog always shows something
            dialog = dialog.add_filter("All Files", &["*"]);
        } else {
            // No specific filter, show all files
            dialog = dialog.add_filter("All Files", &["*"]);
        }

        if kind == "output" {
            // Use pick_folder for output
            dialog.pick_folder().map(|p| p.to_string_lossy().to_string()).unwrap_or_default().into()
        } else {
            dialog.pick_file().map(|p| p.to_string_lossy().to_string()).unwrap_or_default().into()
        }
    });

    // ── Patch info API ───────────────────────────────────────────────
    window.global::<PatchApi>().on_detect_format(|patch_path: SharedString| {
        detect_format(Path::new(patch_path.as_str()))
            .map(|f| f.name().to_string())
            .unwrap_or_else(|_| "Unknown".to_string())
            .into()
    });

    window.global::<PatchApi>().on_file_size(|path: SharedString| {
        std::fs::metadata(Path::new(path.as_str()))
            .map(|m| human_bytes(m.len()))
            .unwrap_or_else(|_| "N/A".to_string())
            .into()
    });

    window.global::<PatchApi>().on_sha256(|path: SharedString| {
        match sha256_file(Path::new(path.as_str())) {
            Ok(hash) => hash.into(),
            Err(_) => "N/A".to_string().into(),
        }
    });

    // ── Sidebar inspection (triggered by Slint `changed` handlers) ──
    window.global::<PatchApi>().on_inspect_rom({
        let weak = window.as_weak();
        move |path: SharedString| {
            let path = path.to_string();
            if path.is_empty() {
                if let Some(w) = weak.upgrade() { w.set_rom_info(String::new().into()); }
                spawn_verdict_update(weak.clone());
                return;
            }
            spawn_sidebar_update(weak.clone(), path, true);
            spawn_verdict_update(weak.clone());
        }
    });
    window.global::<PatchApi>().on_inspect_patch({
        let weak = window.as_weak();
        move |path: SharedString| {
            let path = path.to_string();
            if path.is_empty() {
                if let Some(w) = weak.upgrade() { w.set_patch_info(String::new().into()); }
                spawn_verdict_update(weak.clone());
                return;
            }
            spawn_sidebar_update(weak.clone(), path, false);
            spawn_verdict_update(weak.clone());
        }
    });

    // ── Apply patch API ──────────────────────────────────────────────
    //
    // The handler runs on the UI thread, so it only does cheap work: resolve
    // the output path, reset the panel, flip `busy`, and hand the job to a
    // worker thread. Everything slow (patching, the mismatch dialog, the
    // retry) happens on that worker; log lines and the final state come back
    // through `invoke_from_event_loop`, so the window keeps repainting.
    window.global::<PatchApi>().on_apply_patch({
        let weak_window = window.as_weak();
        move |rom: SharedString, patch: SharedString, output: SharedString, verify: bool| {
            let Some(window) = weak_window.upgrade() else { return };
            if window.get_busy() {
                return; // one job at a time
            }

            let rom = rom.to_string();
            let patch = patch.to_string();
            let out_path = resolve_output_path(&rom, &output);

            window.set_log_text(String::new().into());
            window.set_progress_value(0.0);
            window.set_busy(true);

            log_line(&window, if verify { "🔍 Verification enabled" } else { "⚡ Verification disabled" });
            log_line(&window, format!("   ROM:    {} ({})", rom, file_size_text(&rom)));
            log_line(&window, format!("   Patch:  {} ({})", patch, file_size_text(&patch)));
            log_line(&window, format!("   Output: {}", out_path));
            log_line(&window, "⏳ Patching...");

            // No `expect_before`: the old code set it to the SHA-256 of the ROM
            // it had just hashed, so it always matched and only cost a full
            // read of the ROM on the UI thread. The real source check is the
            // format's own (BPS footer CRC, VCDIFF checksums).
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
            std::thread::spawn(move || {
                run_apply_job(weak, rom, patch, out_path, opts);
            });
        }
    });

    window.run()
}
