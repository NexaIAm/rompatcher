# rompatch

A delta-patching utility for retro ROMs. Rust, no runtime dependencies.

Applies **BPS**, **IPS** and **xdelta3** (VCDIFF) patches, with hash
verification, crash-safe output, safe in-place patching and parallel batch mode.
Built for ROM collections (Redump / No-Intro naming, patch runners), not for a single file.

```
rompatch apply  <SOURCE> <PATCH> [-o OUT] [--in-place] [--overwrite] [--format bps|ips|xdelta3|xd3] [-v|-vv]
rompatch batch  <SOURCE> <PATCH> ... | --manifest LIST.txt [--overwrite] [--format <fmt>] [-v]
rompatch recover  <SOURCE> ...
```

The default output sits **next to the source** as `<source>.patched.<ext>`; an output that
already exists is refused unless `--overwrite` is passed.

Run `rompatch <subcommand> --help` for the full flag list. Exit codes: **0** success ·
**1** a job/patch failed · **2** bad usage (`--format` contradicting the magic bytes is a
usage error, so it exits 2 and a script can tell it apart from a broken patch).

## What it guarantees

* **Nothing half-written, nothing silently replaced.** Bytes go to `<output>.part`, then
  `fsync` + atomic `rename()`. A failed or skipped job leaves **no file at all**. An output
  that already exists is **refused** before a single byte is written unless you pass
  `--overwrite` — and even with it, a job that fails mid-stream rolls back and the
  pre-existing file survives byte-for-byte. Two batch jobs writing the same output refuse
  the whole run up front (they would race the same `.part` staging file).
* **In-place is journalled.** `--in-place` on xdelta3 uses a rollback journal
  (`<source>.xdelta-journal.tmp`) and **keeps the inode**, so hard links see the patched bytes.
  BPS/IPS in-place goes through a staged rename (inode is **replaced** — hard links keep the old
  bytes; this is documented, not hidden). A leftover journal means *the source is torn*, so
  rompatch replays it before patching, and `recover` heals a file without applying anything.
* **Refusal, not a green check mark.** Writing the output onto the source is refused unless
  `--in-place` is given. A `--format` that disagrees with the magic bytes is refused and is
  **inert**: no output, source untouched, journal not healed. `--format` exists for patches whose
  magic cannot describe them (renamed dumps, extensionless scene files) — it lifts *detection*,
  not the codec's own magic requirement.
* **Hashes are honoured for every format** (source before any write, candidate bytes before
  publishing, published file after). A manifest line promising hashes is never a silent no-op;
  `--no-verify` announces that it is ignoring them.
* **Batch is per-job isolated.** One broken patch fails one row; the other jobs stand, exit 1.
* Colour respects `NO_COLOR` and a non-TTY stdout.

## Zipped ROMs and patches

A source or patch named `*.zip` is **opened**, not patched as raw bytes: the one ROM (or
patch) inside is extracted next to the output, patched with every guarantee above, and the
temp file is removed afterwards — on success, failure or panic. An output ending in `.zip`
is written as a **new** zip holding the patched ROM (the default for a zipped source:
`Game.zip` → `Game.patched.zip`); the archive is read back and CRC-checked before it is
published.

* Readmes, images and checksum files inside an archive are ignored. More than one
  candidate ROM (or patch) is **refused**, with the names listed — no guessing.
* The source zip is never modified: `--in-place` on a zip is refused.
* Only `.zip` with a ZIP signature is opened, so `.pk3` / `.apk` / `.jar` targets are still
  patched as the raw files they are.
* Deflate and Deflate64 (Windows' choice for zips over ~2 GB). Other methods are refused
  with a clear error. 7z is not supported yet.

## Library

The engine lives in the `rompatch` crate (the CLI is a thin shell over it), so a GUI can drive
it directly: `apply_with_options`, `apply_batch` / `apply_batch_with_progress`, `resolve_format`,
`recover_in_place`, `parse_manifest` / `load_manifest`, and `bps::expected_source_crc` (read-only
pre-flight: the source CRC32 a BPS patch's footer promises, for a ✅/⚠️ verdict before Apply).
`archive::select_entry` / `archive::rom_crc32` describe the ROM inside a zip from its directory
(no decompression), and `create` accepts zipped original/modified ROMs.
Progress bars are passed *into* the engine and the engine never finishes a bar it does not own.

Workspace members: `rompatch` (library core), `rompatch-cli` (binary `rompatch`),
`rompatch/xdelta3-sys` (vendored **xdelta3 3.2.2 C** encoder — the FFI and the C build stay
isolated from the crate a GUI links against).

## Build and test

Needs a C compiler (the vendored xdelta3 is compiled by `build.rs`; liblzma comes from
`lzma-sys`, statically built, so **no system liblzma is required**). `xdelta3-sys` assumes
LP64/LLP64 (`usize_t` = `unsigned long` = 8 bytes) and is untested on Windows/MSVC.

```
cargo build --release
./test.sh
```

`./test.sh` is the **only** supported way to run the tests: it caps the log at 20 KB and hands
back cargo's exit code. A bare `cargo test` can print whole ROMs on a byte-comparison failure.
Current state: **126 tests, 0 failed** in release; `cargo check --workspace --all-targets` clean.

The design doc and the CLI probe scripts (`probe4a..4d.sh`, one PASS/FAIL line per property)
live outside this repo, in the sibling `rompatch-dev/` folder.

## Licence

* `rompatch` and `rompatch-cli`: **GPL-3.0-only** (see `LICENSE`).
* `rompatch/xdelta3-sys` (vendored xdelta3 3.2.2 C, unmodified): **Apache-2.0**, upstream
  licence included at `rompatch/xdelta3-sys/vendor/xdelta3/LICENSE`.

xDelta3 credit: [jmacd/xdelta](https://github.com/jmacd/xdelta). Decoding uses
[rxdelta3](https://github.com/Lotlab/rxdelta3) (pinned to tag `v0.2.2`); BPS/IPS use
[flips.rs](https://github.com/althonos/flips.rs).
