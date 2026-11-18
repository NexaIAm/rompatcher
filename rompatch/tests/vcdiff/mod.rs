//! Shared VCDIFF fixture builder for integration tests.
//!
//! `mod vcdiff;` from a test file picks this up (Cargo treats a *directory*
//! under `tests/` as a module, not as its own test binary).
//!
//! WHY a builder instead of committed .xd3 files: the fixtures are derived from
//! a known source by the same decoder we are testing, so they stay valid when
//! the fixture sizes change, and the repo keeps no binary blobs.
//!
//! GOTCHA (learned the hard way): `.checksum()` may only be combined with
//! ADD/RUN windows. `copy()` reserves space in our local `target` buffer filled
//! with zeros, so an adler32 computed over it does not match what the decoder
//! computes — the apply then fails with a bogus checksum mismatch. Windows that
//! use `copy()` must omit the checksum flag.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

/// VCDIFF varint (RFC 3284 big-endian, 7 bits per byte, high bit = continuation).
pub fn varint(mut v: u64) -> Vec<u8> {
    let mut digits = Vec::new();
    loop {
        digits.push((v & 0x7f) as u8);
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    digits.reverse();
    let mut out = Vec::new();
    for (i, d) in digits.iter().enumerate() {
        if i == digits.len() - 1 {
            out.push(*d);
        } else {
            out.push(*d | 0x80);
        }
    }
    out
}

pub struct WindowBuilder {
    win_ind: u8,
    src_len: Option<u64>,
    src_pos: Option<u64>,
    target: Vec<u8>,
    data: Vec<u8>,
    inst: Vec<u8>,
    addr: Vec<u8>,
    checksum: bool,
}

impl WindowBuilder {
    pub fn new() -> Self {
        WindowBuilder {
            win_ind: 0,
            src_len: None,
            src_pos: None,
            target: Vec::new(),
            data: Vec::new(),
            inst: Vec::new(),
            addr: Vec::new(),
            checksum: false,
        }
    }

    /// Window references `len` bytes of the source starting at `pos` (VCD_SOURCE).
    pub fn source(mut self, len: u64, pos: u64) -> Self {
        self.win_ind |= 1;
        self.src_len = Some(len);
        self.src_pos = Some(pos);
        self
    }

    pub fn checksum(mut self) -> Self {
        self.win_ind |= 4;
        self.checksum = true;
        self
    }

    pub fn add(mut self, bytes: &[u8]) -> Self {
        self.inst.extend_from_slice(&[1]);
        self.inst.extend_from_slice(&varint(bytes.len() as u64));
        self.data.extend_from_slice(bytes);
        self.target.extend_from_slice(bytes);
        self
    }

    pub fn run(mut self, byte: u8, n: usize) -> Self {
        self.inst.extend_from_slice(&[0]);
        self.inst.extend_from_slice(&varint(n as u64));
        self.data.push(byte);
        self.target.extend(std::iter::repeat_n(byte, n));
        self
    }

    pub fn copy(mut self, addr: u64, size: u64) -> Self {
        self.inst.extend_from_slice(&[19]);
        self.inst.extend_from_slice(&varint(size));
        self.addr.extend_from_slice(&varint(addr));
        self.target.resize(self.target.len() + size as usize, 0);
        self
    }

    /// Encode the window. The second field is the byte offset of the adler32
    /// field inside the returned bytes — used by fixtures that corrupt it.
    pub fn finish(self) -> (Vec<u8>, Option<usize>) {
        let mut out = Vec::new();
        out.push(self.win_ind);
        if let (Some(len), Some(pos)) = (self.src_len, self.src_pos) {
            out.extend_from_slice(&varint(len));
            out.extend_from_slice(&varint(pos));
        }
        let enclen = 1
            + varint(self.target.len() as u64).len()
            + varint(self.data.len() as u64).len()
            + varint(self.inst.len() as u64).len()
            + varint(self.addr.len() as u64).len()
            + self.data.len()
            + self.inst.len()
            + self.addr.len()
            + if self.checksum { 4 } else { 0 };
        out.extend_from_slice(&varint(enclen as u64));
        out.extend_from_slice(&varint(self.target.len() as u64));
        out.push(0);
        out.extend_from_slice(&varint(self.data.len() as u64));
        out.extend_from_slice(&varint(self.inst.len() as u64));
        out.extend_from_slice(&varint(self.addr.len() as u64));
        let cks = if self.checksum {
            let pos = out.len();
            let cks = rxdelta::decoder::checksum::adler32(&self.target);
            out.extend_from_slice(&cks.to_be_bytes());
            Some(pos)
        } else {
            None
        };
        out.extend_from_slice(&self.data);
        out.extend_from_slice(&self.inst);
        out.extend_from_slice(&self.addr);
        (out, cks)
    }
}

/// VCDIFF header: magic + header-verification-data (no ext header, no delta id).
pub fn vcdiff_header() -> Vec<u8> {
    vec![0xD6, 0xC3, 0xC4, 0x00, 0x00]
}

/// Deterministic pseudo-ROM content (compressible but not a single repeated byte,
/// so patch sizes stay realistic).
pub fn pattern(len: usize, salt: u64) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u64 * 31 + salt) % 251) as u8)
        .collect()
}

/// Isolated temp directory per test, so parallel tests never collide.
pub fn temp_dir(test_name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rompatch_{test_name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A valid patch that copies the whole source and appends `suffix`.
///
/// Returns `(patch_bytes, expected_target)`. The target is produced by rxdelta
/// itself, which is the ground truth we compare our output against.
pub fn copy_plus_suffix(source: &[u8], suffix: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut delta = vcdiff_header();
    let (window, _) = WindowBuilder::new()
        .source(source.len() as u64, 0)
        .copy(0, source.len() as u64)
        .add(suffix)
        .finish();
    delta.extend_from_slice(&window);

    let mut target = Vec::new();
    rxdelta::apply(
        &delta,
        Some(source),
        &mut target,
        &rxdelta::ApplyOptions::default(),
    )
    .expect("fixture patch must decode");

    (delta, target)
}

/// A patch that decodes *partially* and then fails mid-stream.
///
/// Window 1 is valid (4096 bytes reach the writer). Window 2 has a flipped
/// adler32, so rxdelta fails after bytes have already been written — exactly the
/// case that used to leave a truncated ROM on disk.
pub fn patch_that_fails_midstream() -> (Vec<u8>, usize) {
    let a: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let b: Vec<u8> = (0..4096).map(|i| (i % 197) as u8).collect();

    let (w1, _) = WindowBuilder::new().add(&a).checksum().finish();
    let (mut w2, pos) = WindowBuilder::new().add(&b).checksum().finish();
    let pos = pos.expect("fixture window must carry a checksum");
    w2[pos] ^= 0xFF;

    let mut delta = vcdiff_header();
    delta.extend_from_slice(&w1);
    delta.extend_from_slice(&w2);
    (delta, a.len())
}

/// Write a `source` / `patch` / `expected` triple into `dir`.
pub struct Fixture {
    pub dir: PathBuf,
    pub source: PathBuf,
    pub patch: PathBuf,
    pub expected: PathBuf,
    pub source_bytes: Vec<u8>,
    pub expected_bytes: Vec<u8>,
}

pub fn fixture(dir: &Path, name: &str, size: usize, salt: u64, suffix: &str) -> Fixture {
    let source_bytes = pattern(size, salt);
    let (delta, expected_bytes) = copy_plus_suffix(&source_bytes, suffix.as_bytes());

    let source = dir.join(format!("{name}.bin"));
    let patch = dir.join(format!("{name}.xd3"));
    let expected = dir.join(format!("{name}.expected"));

    fs::write(&source, &source_bytes).unwrap();
    fs::write(&patch, &delta).unwrap();
    fs::write(&expected, &expected_bytes).unwrap();

    Fixture {
        dir: dir.to_path_buf(),
        source,
        patch,
        expected,
        source_bytes,
        expected_bytes,
    }
}

/// SHA-256 hex of a file, using rxdelta's own hasher so tests need no extra dep.
pub fn sha256_hex(path: &Path) -> String {
    use rxdelta::checksum::Checksum;
    let bytes = fs::read(path).unwrap();
    let mut h = rxdelta::Sha256::new();
    h.update(&bytes);
    rxdelta::encode_hex(&h.digest())
}

/// Compare two byte buffers without printing them in full.
///
/// WHY this exists at all: `assert_eq!` on a 64 KiB `Vec<u8>` Debug-prints **both
/// sides** into the test output. With `./test.sh` tail-truncating the log, a failing
/// byte comparison buries the summary lines we actually need, and running `cargo test`
/// straight (no tail) can push hundreds of KiB into the agent's context in one call.
/// This reports the *location and scale* of the damage instead of the bytes:
/// first differing offset, the two byte values, and how many bytes differ in total.
pub fn assert_bytes_eq(actual: &[u8], expected: &[u8], msg: &str) {
    // Length first: a size difference is its own bug, and the byte loop below
    // (zip) stops at the shorter side, so it would under-report a truncation.
    assert_eq!(
        actual.len(),
        expected.len(),
        "{msg}: length differs ({} vs {})",
        actual.len(),
        expected.len()
    );
    if let Some(i) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        let diffs = actual.iter().zip(expected).filter(|(a, b)| a != b).count();
        panic!(
            "{msg}: first diff at byte {i} (got {}, want {}), {diffs} byte(s) differ",
            actual[i], expected[i]
        );
    }
}

/// The `assert_ne!` counterpart of `assert_bytes_eq`.
///
/// WHY: a plain `assert_ne!` on two 64 KiB buffers prints **both** of them when the
/// assertion fails (i.e. when they are equal) — the exact flood we are avoiding.
/// Failure here is "they are identical", so that is all we need to say.
pub fn assert_bytes_ne(a: &[u8], b: &[u8], msg: &str) {
    if a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y) {
        panic!("{msg}: buffers are identical ({} bytes each)", a.len());
    }
}

/// Assert a path does not exist, with a useful message.
pub fn assert_absent(path: &Path) {
    assert!(
        !path.exists(),
        "expected {:?} NOT to exist, but it does ({} bytes)",
        path,
        fs::metadata(path).map(|m| m.len()).unwrap_or(0)
    );
}

/// The staged temp name rompatch uses while a job is in flight.
pub fn staged_name(out: &Path) -> PathBuf {
    let name = out.file_name().unwrap().to_string_lossy().into_owned();
    out.parent().unwrap_or(Path::new(".")).join(format!("{name}.part"))
}

/// The rollback journal name rxdelta uses for an interrupted in-place write.
///
/// Built from rxdelta's own constant so these tests cannot drift from the real name.
pub fn journal_name(source: &Path) -> PathBuf {
    let mut s = source.as_os_str().to_os_string();
    s.push(rxdelta::IN_PLACE_JOURNAL_SUFFIX);
    PathBuf::from(s)
}

/// Write a journal file by hand, in rxdelta's on-disk format.
///
/// WHY hand-built: the function that writes journals (`write_journal`) is private
/// to rxdelta, so planting one is the only way to test recovery without actually
/// killing a process mid-write. The layout is read straight out of rxdelta's
/// `decoder/in_place.rs`:
///
///   "XDJRNAL" version(1) | orig_len:u64LE | (offset:u64LE, len:u64LE, bytes)*
///
/// That is also worth knowing out loud: our recovery depends on a format we do not
/// control, so if rxdelta bumps the version byte, these tests are what fail loudly
/// instead of silently skipping the recovery.
pub fn plant_journal(source: &Path, orig_len: u64, records: &[(u64, &[u8])]) {
    use std::io::Write as _;

    let path = journal_name(source);
    let mut journal = fs::File::create(&path).unwrap();
    journal.write_all(&[0x58, 0x44, 0x4A, 0x52, 0x4E, 0x41, 0x4C, 0x01]).unwrap();
    journal.write_all(&orig_len.to_le_bytes()).unwrap();
    for (offset, bytes) in records {
        journal.write_all(&offset.to_le_bytes()).unwrap();
        journal.write_all(&(bytes.len() as u64).to_le_bytes()).unwrap();
        journal.write_all(bytes).unwrap();
    }
    journal.flush().unwrap();
}

/// Overwrite `len` bytes at `offset` with `fill`, then resize to `new_len`.
///
/// Models the torn half-write a crashed in-place apply leaves behind: part of the
/// new content is on disk, the rest of the file is gone or still old.
pub fn tear_file(source: &Path, offset: u64, len: usize, fill: u8, new_len: u64) {
    use std::io::{Seek, SeekFrom, Write as _};

    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(source)
        .unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(&vec![fill; len]).unwrap();
    f.set_len(new_len).unwrap();
    f.sync_all().unwrap();
}
