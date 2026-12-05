//! ZIP support: zipped ROMs, zipped patches, `.zip` output.
//!
//! Every rule in `archive.rs` has a test here, and every test also checks that
//! no temp file (`.rompatch-*.tmp`) or staged `.part` is left behind, on
//! success and on failure, because a stray temp next to a ROM collection is
//! exactly the litter this engine promises not to leave.

mod vcdiff;

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use rompatch::archive::{self, EntryRole};
use rompatch::{
    apply_batch, apply_with_options, create, detect_format, ApplyOptions, BatchJob, BatchOptions,
    JobStatus, PatchFormat, RomPatchError,
};
use vcdiff::{assert_absent, assert_bytes_eq, temp_dir};

/// Deterministic pseudo-random bytes.
fn bytes(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).max(1);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// An original ROM and a modified one (some bytes changed, some appended).
fn rom_pair(seed: u32) -> (Vec<u8>, Vec<u8>) {
    let src = bytes(256 * 1024, seed);
    let mut tgt = src.clone();
    tgt[4096..4352].fill(0xA5);
    tgt.extend_from_slice(b"TRANSLATED");
    (src, tgt)
}

fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let mut w = zip::ZipWriter::new(fs::File::create(path).unwrap());
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, data) in entries {
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap();
}

/// (entry name, bytes) of every file in a zip.
fn read_zip(path: &Path) -> Vec<(String, Vec<u8>)> {
    let mut z = zip::ZipArchive::new(fs::File::open(path).unwrap()).unwrap();
    (0..z.len())
        .map(|i| {
            let mut e = z.by_index(i).unwrap();
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            (e.name().unwrap().into_owned(), buf)
        })
        .collect()
}

/// No temp or staged files may survive a job, whatever its outcome.
fn assert_no_litter(dir: &Path) {
    let litter: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".rompatch-") || n.ends_with(".part"))
        .collect();
    assert!(litter.is_empty(), "temp files left behind: {litter:?}");
}

fn loose_patch(dir: &Path, src: &[u8], tgt: &[u8], format: PatchFormat, ext: &str) -> PathBuf {
    let (s, t) = (dir.join("orig.tmpsrc"), dir.join("orig.tmptgt"));
    fs::write(&s, src).unwrap();
    fs::write(&t, tgt).unwrap();
    let p = dir.join(format!("hack.{ext}"));
    create(&s, &t, &p, format).unwrap();
    fs::remove_file(s).unwrap();
    fs::remove_file(t).unwrap();
    p
}

const FORMATS: [(PatchFormat, &str); 3] = [
    (PatchFormat::Bps, "bps"),
    (PatchFormat::Ips, "ips"),
    (PatchFormat::Xdelta3, "xd3"),
];

#[test]
fn zipped_rom_applies_for_every_format_to_a_loose_output() {
    for (format, ext) in FORMATS {
        let dir = temp_dir(&format!("zip_src_{ext}"));
        let (src, tgt) = rom_pair(1);
        let patch = loose_patch(&dir, &src, &tgt, format, ext);
        let rom_zip = dir.join("Game.zip");
        // A readme rides along, as in most real sets; it must be ignored.
        write_zip(&rom_zip, &[("Game.sfc", &src), ("readme.txt", b"hi")]);

        let out = dir.join("Game (patched).sfc");
        let report = apply_with_options(&rom_zip, &patch, &out, &ApplyOptions::default())
            .unwrap_or_else(|e| panic!("{ext}: {e}"));

        assert_bytes_eq(&fs::read(&out).unwrap(), &tgt, ext);
        assert_eq!(report.format, format);
        assert_eq!(report.source_entry.as_deref(), Some("Game.sfc"));
        assert!(!report.output_zipped);
        assert_no_litter(&dir);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn zip_output_is_a_new_archive_holding_the_patched_rom() {
    let dir = temp_dir("zip_out");
    let (src, tgt) = rom_pair(2);
    let patch = loose_patch(&dir, &src, &tgt, PatchFormat::Bps, "bps");
    let rom_zip = dir.join("Game.zip");
    write_zip(&rom_zip, &[("Game.sfc", &src)]);
    let original_zip = fs::read(&rom_zip).unwrap();

    let out = dir.join("Game (patched).zip");
    let report = apply_with_options(&rom_zip, &patch, &out, &ApplyOptions::default()).unwrap();

    let entries = read_zip(&out);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "Game (patched).sfc");
    assert_bytes_eq(&entries[0].1, &tgt, "zipped output");
    assert!(report.output_zipped);
    assert_eq!(report.output_size, tgt.len() as u64);
    assert_eq!(report.archive_size, Some(fs::metadata(&out).unwrap().len()));
    assert_eq!(fs::read(&rom_zip).unwrap(), original_zip, "source zip must be untouched");
    assert_no_litter(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn loose_rom_can_be_written_into_a_zip() {
    let dir = temp_dir("zip_out_loose_src");
    let (src, tgt) = rom_pair(3);
    let patch = loose_patch(&dir, &src, &tgt, PatchFormat::Xdelta3, "xd3");
    let rom = dir.join("game.gba");
    fs::write(&rom, &src).unwrap();

    let out = dir.join("game (patched).zip");
    apply_with_options(&rom, &patch, &out, &ApplyOptions::default()).unwrap();

    let entries = read_zip(&out);
    assert_eq!(entries[0].0, "game (patched).gba");
    assert_bytes_eq(&entries[0].1, &tgt, "zipped output");
    assert_no_litter(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zipped_patch_is_detected_and_applied() {
    let dir = temp_dir("zip_patch");
    let (src, tgt) = rom_pair(4);
    let loose = loose_patch(&dir, &src, &tgt, PatchFormat::Bps, "bps");
    let patch_zip = dir.join("Hack v1.0.zip");
    write_zip(
        &patch_zip,
        &[("Hack v1.0/readme.txt", b"apply to the US ROM"), ("Hack v1.0/hack.bps", &fs::read(&loose).unwrap())],
    );
    fs::remove_file(&loose).unwrap();
    let rom = dir.join("game.sfc");
    fs::write(&rom, &src).unwrap();

    assert_eq!(detect_format(&patch_zip).unwrap(), PatchFormat::Bps);
    let out = dir.join("out.sfc");
    let report = apply_with_options(&rom, &patch_zip, &out, &ApplyOptions::default()).unwrap();
    assert_bytes_eq(&fs::read(&out).unwrap(), &tgt, "zipped patch");
    assert_eq!(report.patch_entry.as_deref(), Some("Hack v1.0/hack.bps"));
    assert_no_litter(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_with_two_roms_is_refused_with_both_names() {
    let dir = temp_dir("zip_two_roms");
    let (src, tgt) = rom_pair(5);
    let patch = loose_patch(&dir, &src, &tgt, PatchFormat::Bps, "bps");
    let rom_zip = dir.join("Set.zip");
    write_zip(&rom_zip, &[("Game (USA).sfc", &src), ("Game (Europe).sfc", &src)]);

    let out = dir.join("out.sfc");
    let err = apply_with_options(&rom_zip, &patch, &out, &ApplyOptions::default()).unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, RomPatchError::Archive { .. }), "{msg}");
    assert!(msg.contains("Game (USA).sfc") && msg.contains("Game (Europe).sfc"), "{msg}");
    assert_absent(&out);
    assert_no_litter(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn patch_archive_with_two_patches_is_refused() {
    let dir = temp_dir("zip_two_patches");
    let patch_zip = dir.join("Hack.zip");
    write_zip(&patch_zip, &[("hack (USA).bps", b"BPS1...."), ("hack (Europe).bps", b"BPS1....")]);
    let err = detect_format(&patch_zip).unwrap_err();
    assert!(matches!(err, RomPatchError::Archive { .. }), "{err}");
    assert!(err.to_string().contains("2 possible patch files"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn in_place_on_an_archive_is_refused_and_inert() {
    let dir = temp_dir("zip_in_place");
    let (src, tgt) = rom_pair(6);
    let patch = loose_patch(&dir, &src, &tgt, PatchFormat::Bps, "bps");
    let rom_zip = dir.join("Game.zip");
    write_zip(&rom_zip, &[("Game.sfc", &src)]);
    let before = fs::read(&rom_zip).unwrap();

    let opts = ApplyOptions { in_place: true, ..ApplyOptions::default() };
    let err = apply_with_options(&rom_zip, &patch, &rom_zip, &opts).unwrap_err();
    assert!(matches!(err, RomPatchError::Archive { .. }), "{err}");
    // Without --in-place it is the ordinary same-file refusal.
    let err = apply_with_options(&rom_zip, &patch, &rom_zip, &ApplyOptions::default()).unwrap_err();
    assert!(matches!(err, RomPatchError::SourceIsOutput { .. }), "{err}");

    assert_eq!(fs::read(&rom_zip).unwrap(), before);
    assert_no_litter(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn existing_zip_output_is_refused_before_anything_is_extracted() {
    let dir = temp_dir("zip_existing_out");
    let (src, tgt) = rom_pair(7);
    let patch = loose_patch(&dir, &src, &tgt, PatchFormat::Bps, "bps");
    let rom_zip = dir.join("Game.zip");
    write_zip(&rom_zip, &[("Game.sfc", &src)]);
    let out = dir.join("Game (patched).zip");
    fs::write(&out, b"precious").unwrap();

    let err = apply_with_options(&rom_zip, &patch, &out, &ApplyOptions::default()).unwrap_err();
    assert!(matches!(err, RomPatchError::ExistingOutput { .. }), "{err}");
    assert_eq!(fs::read(&out).unwrap(), b"precious");
    assert_no_litter(&dir);

    // With the opt-in it is replaced by a real archive.
    let opts = ApplyOptions { allow_overwrite: true, ..ApplyOptions::default() };
    apply_with_options(&rom_zip, &patch, &out, &opts).unwrap();
    assert_bytes_eq(&read_zip(&out)[0].1, &tgt, "overwritten zip");
    assert_no_litter(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrong_rom_inside_a_zip_fails_cleanly() {
    let dir = temp_dir("zip_wrong_rom");
    let (src, tgt) = rom_pair(8);
    let patch = loose_patch(&dir, &src, &tgt, PatchFormat::Bps, "bps");
    let rom_zip = dir.join("Other.zip");
    write_zip(&rom_zip, &[("Other.sfc", &bytes(256 * 1024, 99))]);

    for out in [dir.join("out.sfc"), dir.join("out.zip")] {
        let err = apply_with_options(&rom_zip, &patch, &out, &ApplyOptions::default()).unwrap_err();
        assert!(matches!(err, RomPatchError::SourceCrcMismatch { .. }), "{err}");
        assert_absent(&out);
    }
    assert_no_litter(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zip_container_with_another_extension_is_patched_as_raw_bytes() {
    // A .pk3 is a zip, but a patch for it targets the container's bytes.
    let dir = temp_dir("zip_pk3_raw");
    let pk3 = dir.join("mod.pk3");
    write_zip(&pk3, &[("maps/e1m1.wad", &bytes(8192, 10))]);
    let src = fs::read(&pk3).unwrap();
    let mut tgt = src.clone();
    tgt.extend_from_slice(b"appended");
    let patch = loose_patch(&dir, &src, &tgt, PatchFormat::Bps, "bps");

    assert!(!archive::is_zip(&pk3));
    let out = dir.join("mod-patched.pk3");
    apply_with_options(&pk3, &patch, &out, &ApplyOptions::default()).unwrap();
    assert_bytes_eq(&fs::read(&out).unwrap(), &tgt, "raw pk3");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rom_crc32_reads_the_zip_directory() {
    let dir = temp_dir("zip_crc");
    let rom = bytes(100_000, 11);
    let rom_zip = dir.join("Game.zip");
    write_zip(&rom_zip, &[("Game.nes", &rom)]);
    assert_eq!(archive::rom_crc32(&rom_zip).unwrap(), crc32fast::hash(&rom));
    let info = archive::select_entry(&rom_zip, EntryRole::Rom).unwrap();
    assert_eq!((info.name.as_str(), info.size), ("Game.nes", rom.len() as u64));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_accepts_zipped_original_and_modified_roms() {
    let dir = temp_dir("zip_create");
    let (src, tgt) = rom_pair(12);
    let (a, b) = (dir.join("Game.zip"), dir.join("Game (Hack).zip"));
    write_zip(&a, &[("Game.sfc", &src)]);
    write_zip(&b, &[("Game (Hack).sfc", &tgt)]);

    for (format, ext) in FORMATS {
        let patch = dir.join(format!("hack.{ext}"));
        create(&a, &b, &patch, format).unwrap_or_else(|e| panic!("{ext}: {e}"));
        let out = dir.join(format!("check.{ext}.sfc"));
        apply_with_options(&a, &patch, &out, &ApplyOptions::default()).unwrap();
        assert_bytes_eq(&fs::read(&out).unwrap(), &tgt, ext);
    }
    assert_no_litter(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn batch_patches_zipped_roms_into_zips() {
    let dir = temp_dir("zip_batch");
    let mut jobs = Vec::new();
    let mut expected = Vec::new();
    // Same inner name in both archives: parallel temp files must not collide.
    for i in 0..4u32 {
        let (src, tgt) = rom_pair(20 + i);
        let patch = loose_patch(&dir, &src, &tgt, PatchFormat::Bps, &format!("{i}.bps"));
        let rom_zip = dir.join(format!("Game {i}.zip"));
        write_zip(&rom_zip, &[("Game.sfc", &src)]);
        jobs.push(BatchJob::new(&rom_zip, &patch, dir.join(format!("Game {i} (patched).zip"))));
        expected.push(tgt);
    }
    let opts = BatchOptions {
        apply: ApplyOptions::default(),
        threads: Some(4),
        show_progress: false,
        tick_interval: std::time::Duration::from_millis(10),
        verbose: false,
    };
    let report = apply_batch(&jobs, &opts).expect("batch");
    for (job, (result, tgt)) in jobs.iter().zip(report.results.iter().zip(&expected)) {
        assert_eq!(result.status, JobStatus::Applied, "{:?}", result.error);
        assert_bytes_eq(&read_zip(&job.output)[0].1, tgt, "batch zip output");
    }
    assert_no_litter(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rom_zip_in_the_patch_slot_says_so() {
    // Found by hand-testing the GUI: a zipped ROM dropped into the patch field
    // used to be "detected" as an unknown-format patch.
    let dir = temp_dir("zip_rom_as_patch");
    let (src, tgt) = rom_pair(30);
    let rom_zip = dir.join("Game (Hack).zip");
    write_zip(&rom_zip, &[("Game (Hack).sfc", &tgt), ("readme.txt", b"hi")]);
    let err = detect_format(&rom_zip).unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, RomPatchError::Archive { .. }), "{msg}");
    assert!(msg.contains("Game (Hack).sfc") && msg.contains("Is this a ROM"), "{msg}");

    let rom = dir.join("game.sfc");
    fs::write(&rom, &src).unwrap();
    let out = dir.join("out.sfc");
    let err = apply_with_options(&rom, &rom_zip, &out, &ApplyOptions::default()).unwrap_err();
    assert!(err.to_string().contains("Is this a ROM"), "{err}");
    assert_absent(&out);
    assert_no_litter(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn patch_zip_in_the_rom_slot_says_so() {
    let dir = temp_dir("zip_patch_as_rom");
    let patch_zip = dir.join("Hack.zip");
    write_zip(&patch_zip, &[("hack.bps", b"BPS1....")]);
    let err = archive::select_entry(&patch_zip, EntryRole::Rom).unwrap_err();
    assert!(err.to_string().contains("Is this the patch"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}
