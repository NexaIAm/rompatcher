//! ZIP support: patch a ROM (or use a patch) straight out of a `.zip`, and
//! optionally write the patched ROM back into a new `.zip`.
//!
//! WHY extract-to-temp instead of patching from memory: every guarantee the
//! engine makes (staged `.part` output, overwrite refusal, hash checks, journal
//! rules) is written against *paths*. Extracting the one entry we need to a
//! temp file and running the unchanged plain-file pipeline on it keeps all of
//! them, and keeps a 4 GB disc image out of RAM. The temp files live next to
//! the output (same filesystem, known to be writable) and are removed by a
//! drop guard, on success, on error and on panic.
//!
//! Rules (each one a refusal, never a guess):
//!   * An archive must hold exactly **one** candidate file for its role. Text,
//!     images and checksum files are ignored; for a ROM, patch files are
//!     ignored too; for a patch, files with a patch extension win. Anything
//!     still ambiguous is refused with the candidate names listed.
//!   * The original archive is never modified. `--in-place` with an archive is
//!     refused; a `.zip` output is always a **new** archive.
//!   * Only ZIP, and only a file that is both named `.zip` and starts with a
//!     ZIP signature (`PK\x03\x04`, or `PK\x05\x06` for an empty archive). See
//!     [`is_zip`] for why the extension matters here.

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::RomPatchError;

/// What an archive is being asked for: decides which entry is "the one".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryRole {
    Rom,
    Patch,
}

/// A selected archive entry, as the central directory describes it.
///
/// `crc32` comes from the directory, so it is free: no decompression. The zip
/// reader re-checks it while extracting, so a lying directory fails the read.
#[derive(Debug, Clone)]
pub struct EntryInfo {
    pub index: usize,
    pub name: String,
    pub size: u64,
    pub crc32: u32,
}

/// Extensions that are never the payload (readmes, artwork, checksum lists).
const IGNORED_EXTS: &[&str] = &[
    "txt", "nfo", "diz", "md", "pdf", "rtf", "doc", "jpg", "jpeg", "png", "gif", "bmp", "webp",
    "htm", "html", "url", "sfv", "md5", "sha1", "sha256", "crc", "ini", "xml", "json", "log",
];

/// Extensions that mark a patch file.
const PATCH_EXTS: &[&str] = &["bps", "ips", "xd3", "xdelta", "xdelta3", "vcdiff", "ups", "pps"];

fn archive_err(path: &Path, reason: impl Into<String>) -> RomPatchError {
    RomPatchError::Archive {
        path: path.display().to_string(),
        reason: reason.into(),
    }
}

fn zip_err(path: &Path, e: zip::result::ZipError) -> RomPatchError {
    archive_err(path, e.to_string())
}

/// True when `path` is a ZIP **archive to open**: a `.zip` extension *and* a
/// ZIP signature. Unreadable or short files are "not a zip" and fall through to
/// the normal error paths.
///
/// WHY both: plenty of legitimate patch targets are ZIP containers under
/// another name (`.pk3` game data, `.apk`, `.jar`), and a patch for one of
/// those must see the container's raw bytes, not its first entry. The magic
/// check keeps a mislabelled non-zip from being "opened" as one.
pub fn is_zip(path: &Path) -> bool {
    if !is_zip_path(path) {
        return false;
    }
    let mut magic = [0u8; 4];
    match File::open(path).and_then(|mut f| f.read_exact(&mut magic)) {
        Ok(()) => &magic == b"PK\x03\x04" || &magic == b"PK\x05\x06",
        Err(_) => false,
    }
}

/// True when an *output* path asks for a zip (by extension: it does not exist yet).
pub fn is_zip_path(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("zip"))
}

fn ext_of(name: &str) -> String {
    Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_junk(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    name.starts_with("__MACOSX/")
        || base.starts_with("._")
        || base == ".DS_Store"
        || base.eq_ignore_ascii_case("thumbs.db")
        || IGNORED_EXTS.contains(&ext_of(name).as_str())
}

fn open_archive(path: &Path) -> Result<zip::ZipArchive<BufReader<File>>, RomPatchError> {
    let file = File::open(path)?;
    zip::ZipArchive::new(BufReader::new(file)).map_err(|e| zip_err(path, e))
}

/// Pick the entry an archive holds for `role`, or refuse with the reason.
pub fn select_entry(archive: &Path, role: EntryRole) -> Result<EntryInfo, RomPatchError> {
    let zip = open_archive(archive)?;
    let mut files = Vec::new();
    for i in 0..zip.len() {
        let entry = zip.by_index_data(i).map_err(|e| zip_err(archive, e))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().map_err(|e| zip_err(archive, e))?.into_owned();
        if is_junk(&name) {
            continue;
        }
        files.push(EntryInfo {
            index: i,
            name,
            size: entry.size(),
            crc32: entry.crc32(),
        });
    }

    // A patch inside a zip must carry a patch extension. WHY no "any file"
    // fallback: it once picked the ROM out of a zipped *ROM* dropped into the
    // patch field and reported "unrecognized patch format", hiding the real
    // mistake. Refusing with the archive's contents names it.
    let is_patch = |e: &EntryInfo| PATCH_EXTS.contains(&ext_of(&e.name).as_str());
    let (candidates, others): (Vec<EntryInfo>, Vec<EntryInfo>) = match role {
        EntryRole::Rom => files.into_iter().partition(|e| !is_patch(e)),
        EntryRole::Patch => files.into_iter().partition(|e| is_patch(e)),
    };

    let what = match role {
        EntryRole::Rom => "ROM",
        EntryRole::Patch => "patch",
    };
    let list = |entries: &[EntryInfo]| {
        let mut names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        names.sort_unstable();
        let shown = names.iter().take(8).copied().collect::<Vec<_>>().join(", ");
        if names.len() > 8 {
            format!("{shown} and {} more", names.len() - 8)
        } else {
            shown
        }
    };
    match candidates.len() {
        1 => Ok(candidates.into_iter().next().expect("len is 1")),
        0 if others.is_empty() => Err(archive_err(archive, format!("no {what} file found inside the archive"))),
        0 => {
            let hint = match role {
                EntryRole::Patch => format!(
                    "no patch file (.bps, .ips, .xd3, .xdelta, .vcdiff) inside; it holds {}. \
                     Is this a ROM rather than a patch?",
                    list(&others)
                ),
                EntryRole::Rom => format!(
                    "no ROM inside; it only holds patch files ({}). Is this the patch rather than the ROM?",
                    list(&others)
                ),
            };
            Err(archive_err(archive, hint))
        }
        n => Err(archive_err(
            archive,
            format!(
                "{n} possible {what} files inside ({}); extract the one you mean and use it directly",
                list(&candidates)
            ),
        )),
    }
}

/// The first bytes of the selected entry, for format detection.
pub(crate) fn entry_prefix(archive: &Path, role: EntryRole, n: usize) -> Result<Vec<u8>, RomPatchError> {
    let info = select_entry(archive, role)?;
    let mut zip = open_archive(archive)?;
    let entry = zip.by_index(info.index).map_err(|e| zip_err(archive, e))?;
    let mut buf = Vec::with_capacity(n);
    entry.take(n as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// SHA-256 (hex) of the selected entry's bytes, streamed — for display.
pub fn entry_sha256(archive: &Path, role: EntryRole) -> Result<String, RomPatchError> {
    use rxdelta::checksum::Checksum;
    let info = select_entry(archive, role)?;
    let mut zip = open_archive(archive)?;
    let mut entry = zip.by_index(info.index).map_err(|e| zip_err(archive, e))?;
    let mut hasher = rxdelta::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = entry.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(rxdelta::encode_hex(&hasher.digest()))
}

/// CRC32 of a ROM, whether loose or zipped. For a zip this is the directory's
/// CRC of the selected entry, so a BPS pre-flight check costs no decompression.
pub fn rom_crc32(path: &Path) -> Result<u32, RomPatchError> {
    if is_zip(path) {
        Ok(select_entry(path, EntryRole::Rom)?.crc32)
    } else {
        crate::bps::file_crc32(path)
    }
}

// ── temp files ──────────────────────────────────────────────────────────

/// A temp file that is deleted when dropped (success, error or panic).
pub(crate) struct TempFile {
    path: PathBuf,
}

impl TempFile {
    /// A fresh, unused name in `dir`: `.rompatch-<pid>-<n>-<tag>.tmp`. The
    /// counter makes parallel batch jobs in one directory collision-free.
    pub(crate) fn new_in(dir: &Path, tag: &str) -> TempFile {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        TempFile {
            path: dir.join(format!(".rompatch-{}-{n}-{tag}.tmp", std::process::id())),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        // The plain pipeline stages through `<path>.part`; never leave it behind.
        let _ = std::fs::remove_file(crate::output::temp_path_for(&self.path));
    }
}

/// The directory temp files for a job go into: the output's own directory.
pub(crate) fn work_dir_for(out: &Path) -> PathBuf {
    out.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_path_buf()
}

/// Extract the selected entry to a temp file in `dir`.
pub(crate) fn extract_to_temp(
    archive: &Path,
    role: EntryRole,
    dir: &Path,
) -> Result<(TempFile, EntryInfo), RomPatchError> {
    let info = select_entry(archive, role)?;
    let mut zip = open_archive(archive)?;
    let mut entry = zip.by_index(info.index).map_err(|e| zip_err(archive, e))?;
    if entry.encrypted() {
        return Err(archive_err(archive, format!("{} is password-protected", info.name)));
    }
    let temp = TempFile::new_in(dir, match role {
        EntryRole::Rom => "rom",
        EntryRole::Patch => "patch",
    });
    let mut file = File::create(temp.path())?;
    // `copy` reads the entry to its end, which is where the zip reader checks
    // the CRC: a corrupt entry fails here, before any patcher sees its bytes.
    std::io::copy(&mut entry, &mut file).map_err(|e| {
        archive_err(archive, format!("could not extract {}: {e}", info.name))
    })?;
    file.flush()?;
    Ok((temp, info))
}

/// Write `src` as the single entry `entry_name` of a **new** zip at `out`.
///
/// Same publish rule as every other output: built at `<out>.part`, synced, then
/// renamed. Before publishing, the entry is read back and its CRC compared with
/// the CRC of `src`, so a zip that does not hold exactly the patched bytes is
/// never published. Returns the published archive's size.
pub(crate) fn zip_single_file(src: &Path, entry_name: &str, out: &Path) -> Result<u64, RomPatchError> {
    let part = crate::output::temp_path_for(out);
    let result = (|| -> Result<u64, RomPatchError> {
        let size = std::fs::metadata(src)?.len();
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            // ZIP64 only when needed: smaller headers, and older tools read it.
            .large_file(size >= u32::MAX as u64);
        let mut writer = zip::ZipWriter::new(File::create(&part)?);
        writer
            .start_file(entry_name, options)
            .map_err(|e| zip_err(out, e))?;
        let mut input = BufReader::new(File::open(src)?);
        std::io::copy(&mut input, &mut writer)?;
        let file = writer.finish().map_err(|e| zip_err(out, e))?;
        file.sync_all()?;
        drop(file);

        // Read back what we are about to publish.
        let expected = crate::bps::file_crc32(src)?;
        let mut zip = open_archive(&part)?;
        let mut entry = zip.by_index(0).map_err(|e| zip_err(out, e))?;
        let mut hasher = crc32fast::Hasher::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = hasher.finalize();
        if actual != expected {
            return Err(archive_err(
                out,
                format!("written archive does not round-trip (CRC32 {actual:08X}, expected {expected:08X})"),
            ));
        }
        drop(entry);
        drop(zip);

        std::fs::rename(&part, out)?;
        Ok(std::fs::metadata(out)?.len())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

/// The name the patched ROM gets inside an output zip: the zip's own stem
/// plus the ROM's extension (`Game (patched).zip` → `Game (patched).sfc`).
pub(crate) fn output_entry_name(out: &Path, rom_name: &str) -> String {
    let stem = out.file_stem().unwrap_or_default().to_string_lossy();
    match ext_of(rom_name) {
        e if e.is_empty() => stem.into_owned(),
        e => format!("{stem}.{e}"),
    }
}
