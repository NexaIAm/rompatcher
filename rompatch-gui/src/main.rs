//! rompatch-gui: Slint frontend for the rompatch engine.
//!
//! Thin wrapper over the `rompatch` library crate — no logic duplication.
//! The GUI calls `apply_with_options()` directly, exactly like the CLI does.

use slint::PlatformError;
use slint::SharedString;
use std::path::Path;
use rompatch::{ApplyOptions, detect_format};
use std::time::SystemTime;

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

/// Check if the error is a hash mismatch.
fn is_hash_mismatch(error: &rompatch::RomPatchError) -> bool {
    matches!(error, rompatch::RomPatchError::HashMismatch { .. }) ||
    matches!(error, rompatch::RomPatchError::Xdelta(rompatch::xdelta::XdeltaError::FileChecksumMismatch { .. }))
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
    window.global::<PatchApi>().on_apply_patch({
        let weak_window = window.as_weak();
        move |rom: SharedString, patch: SharedString, output: SharedString, verify: bool| {
            let window = match weak_window.upgrade() {
                Some(w) => w,
                None => return,
            };

            let rom = rom.to_string();
            let patch = patch.to_string();
            let output = output.to_string();

            // Default output: same folder as ROM, with "(patched)" in the name
            // If a folder is selected, use that folder + default filename
            let out_path = if output.is_empty() {
                let rom_path = Path::new(&rom);
                let stem = rom_path.file_stem().unwrap_or_default().to_string_lossy();
                let ext = rom_path.extension().unwrap_or_default().to_string_lossy();
                let dir = rom_path.parent().unwrap_or_else(|| Path::new("."));
                dir.join(format!("{} (patched).{}", stem, ext)).to_string_lossy().to_string()
            } else {
                // Check if the output is a folder or a file
                let output_path = Path::new(&output);
                if output_path.is_dir() {
                    // It's a folder, so join with the default filename
                    let rom_path = Path::new(&rom);
                    let stem = rom_path.file_stem().unwrap_or_default().to_string_lossy();
                    let ext = rom_path.extension().unwrap_or_default().to_string_lossy();
                    output_path.join(format!("{} (patched).{}", stem, ext)).to_string_lossy().to_string()
                } else {
                    // It's a file path, use as-is
                    output.clone()
                }
            };

            // Reset log and progress
            window.set_log_text(String::new().into());
            window.set_progress_value(0.0);

            // Compute the source hash so the library can verify it matches the patch
            let source_hash = if verify {
                sha256_file(Path::new(&rom)).unwrap_or_default()
            } else {
                String::new()
            };

            let opts = ApplyOptions {
                verify,
                idempotent_skip: false,
                expect_before: if verify { Some(source_hash) } else { None },
                expect_after: None,
                in_place: false,
                force_format: None,
                allow_overwrite: false,
            };
            
            // Log the verification status
            if verify {
                log_line(&window, "🔍 Verification enabled");
            } else {
                log_line(&window, "⚡ Verification disabled");
            }

            log_line(&window, "📄 Reading patch file...");
            log_line(&window, format!("   ROM:  {} ({} bytes)", rom, human_bytes(std::fs::metadata(Path::new(&rom)).map(|m| m.len()).unwrap_or(0))));
            log_line(&window, format!("   Patch: {} ({} bytes)", patch, human_bytes(std::fs::metadata(Path::new(&patch)).map(|m| m.len()).unwrap_or(0))));
            log_line(&window, format!("   Output: {}", out_path));

            let start = SystemTime::now();
            
            // Run the apply in a background thread so the UI stays responsive
            let rom_path = Path::new(&rom).to_path_buf();
            let patch_path = Path::new(&patch).to_path_buf();
            let out_path_buf = Path::new(&out_path).to_path_buf();
            
            // Clone opts so we can use it again if the user chooses to apply anyway
            let opts_clone = opts.clone();
            
            // Use a channel to signal completion
            let (tx, rx) = std::sync::mpsc::channel();
            
            std::thread::spawn(move || {
                let result = rompatch::apply_with_options(&rom_path, &patch_path, &out_path_buf, &opts_clone);
                let _ = tx.send(result);
            });

            // Poll for completion and update progress
            let mut last_log_time = SystemTime::now();
            loop {
                // Check if the apply is done
                if let Ok(result) = rx.try_recv() {
                    let elapsed = start.elapsed().map(|d| d.as_millis()).unwrap_or(0);
                    
                    match result {
                        Ok(report) => {
                            log_line(&window, format!(
                                "✅ Patch applied successfully!\n\n\
                                 Format: {}\n\
                                 Output: {} ({} bytes)\n\
                                 Time: {} ms\n\
                                 Verified: {}\n\
                                 In-place: {}",
                                report.format.name(),
                                out_path,
                                report.output_size,
                                elapsed,
                                report.source_verified,
                                report.in_place,
                            ));
                            window.set_progress_value(1.0);
                        }
                        Err(e) => {
                            log_line(&window, format!("❌ Error: {}", e));
                            
                            // Check if it's a hash mismatch error and show a dialog
                            if is_hash_mismatch(&e) {
                                if let Some((phase, expected, actual)) = extract_hash_mismatch(&e) {
                                    let message = format!(
                                        "⚠️  ROM Hash Mismatch\n\n\
                                         The {} hash doesn't match the patch's expected hash.\n\n\
                                         Expected: {}\n\
                                         Actual:   {}\n\n\
                                         This often happens when:\n\
                                         • The ROM is already patched\n\
                                         • The patch was made for a different region\n\
                                         • The ROM is from a different source\n\n\
                                         What do you want to do?",
                                        phase, expected, actual
                                    );
                                    
                                    log_line(&window, &message);
                                    
                                    let title = "ROM Hash Mismatch".to_string();
                                    let response = rfd::MessageDialog::new()
                                        .set_title(&title)
                                        .set_description(&message)
                                        .set_buttons(rfd::MessageButtons::YesNo)
                                        .show();
                                    
                                    match response {
                                        rfd::MessageDialogResult::Yes => {
                                            log_line(&window, "🔓 Verification skipped — applying patch anyway...");
                                            
                                            let opts_no_verify = ApplyOptions {
                                                verify: false,
                                                expect_before: None,
                                                ..opts.clone()
                                            };
                                            
                                            let result = rompatch::apply_with_options(
                                                Path::new(&rom),
                                                Path::new(&patch),
                                                Path::new(&out_path),
                                                &opts_no_verify,
                                            );
                                            
                                            match result {
                                                Ok(report) => {
                                                    log_line(&window, format!(
                                                        "✅ Patch applied (verification skipped)!\n\n\
                                                         Format: {}\n\
                                                         Output: {} ({} bytes)\n\
                                                         Time: {} ms",
                                                        report.format.name(),
                                                        out_path,
                                                        report.output_size,
                                                        report.elapsed_ms,
                                                    ));
                                                    window.set_progress_value(1.0);
                                                }
                                                Err(e) => {
                                                    log_line(&window, format!("❌ Error: {}", e));
                                                }
                                            }
                                        }
                                        rfd::MessageDialogResult::No => {
                                            log_line(&window, "❌ Patch application cancelled by user.");
                                        }
                                        _ => {
                                            log_line(&window, "❌ Patch application cancelled.");
                                        }
                                    }
                                }
                            }
                        }
                    }
                    break;
                }
                
                // Still running — update progress bar with a spinner effect
                let elapsed = start.elapsed().map(|d| d.as_millis()).unwrap_or(0) as f32;
                let progress = (elapsed % 1000.0) / 1000.0; // 0.0 to 1.0, cycles every second
                window.set_progress_value(progress);
                
                // Log elapsed time every 500ms
                if last_log_time.elapsed().map(|d| d.as_millis()).unwrap_or(0) > 500 {
                    log_line(&window, format!("   ... patching ({} ms)", elapsed));
                    last_log_time = SystemTime::now();
                }
                
                // Small sleep to avoid busy-waiting
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    });

    window.run()
}
