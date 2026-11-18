//! Batch manifests (Phase 4b, `batch --manifest FILE`).
//!
//! Batch v1 had no per-file hashes, which made two good features inert:
//! idempotent skip (it can only fire when the target hash is known) and the
//! source guard `--in-place` depends on. Both are *per-file* facts, so they
//! cannot live in a single CLI flag — they need a file. That is this module.
//!
//! ## Format
//!
//! One job per line, fields split on whitespace with quote support:
//!
//! ```text
//! # comments start with '#' at the start of a token; blank lines are ignored
//! game.rom                       update.xd3    149803df...c16   -
//! "Final Fantasy VI (USA).sfc"   ff6.bps       9f2c...
//! /roms/chrono.xd3               chrono.xd3    7a1b...          3c9d...
//! ```
//!
//! Columns: `SOURCE  PATCH  [AFTER_SHA256]  [BEFORE_SHA256]`
//!
//! * `AFTER`  — the expected **output** hash. Enables idempotent skip (if the
//!   source already equals the target, nothing is written) and output
//!   verification for *every* format, not just xdelta3.
//! * `BEFORE` — the expected **source** hash. This is the only check that can
//!   stop a wrong patch before the file is touched, i.e. the guard
//!   `--in-place` relies on (DESIGN §Phase 4a: `expect_after` is a *post-write*
//!   check on rxdelta's journalled path).
//! * `-` in a hash column = "no hash here, keep the column". It exists because
//!   `BEFORE` is the 4th column: without a placeholder you could not state a
//!   source hash without also stating a target hash.
//!
//! WHY whitespace + quotes and not TSV: Redump/No-Intro names are full of
//! spaces and parentheses (`Final Fantasy VI (USA).sfc`). Quoting keeps a
//! hand-edited manifest readable; strict TSV would make hand editing fragile
//! (invisible tabs, and one stray tab silently corrupts a line).
//!
//! Relative paths resolve against the **manifest's own directory**, so a list
//! in `~/collection/lists/ff6.txt` can name `../roms/ff6.sfc` and work from any
//! working directory.

use std::fs;
use std::path::{Path, PathBuf};

use crate::RomPatchError;

/// One manifest line, already validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub source: PathBuf,
    pub patch: PathBuf,
    /// Expected **output** SHA-256 (hex). `None` when the column was `-`/absent.
    pub expect_after: Option<String>,
    /// Expected **source** SHA-256 (hex).
    pub expect_before: Option<String>,
    /// 1-based line number in the manifest, for error reporting.
    pub line: usize,
}

impl ManifestEntry {
    /// A short label for tables and progress rows.
    pub fn label(&self) -> String {
        self.source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.source.display().to_string())
    }
}

fn err(line: usize, reason: impl Into<String>) -> RomPatchError {
    RomPatchError::Manifest {
        line,
        reason: reason.into(),
    }
}

/// Validate a SHA-256 hex string: exactly 64 hex digits, case-insensitive.
///
/// WHY strict: a truncated hash pasted from a checksum tool is the single most
/// likely manifest typo, and a "prefix match" would silently accept it.
fn validate_hash(value: &str, column: &str, line: usize) -> Result<Option<String>, RomPatchError> {
    if value == "-" {
        return Ok(None);
    }
    if value.len() != 64 {
        return Err(err(
            line,
            format!(
                "{column} hash must be 64 hex characters (SHA-256), got {} characters in {value:?}; use '-' for no hash",
                value.len()
            ),
        ));
    }
    if !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err(
            line,
            format!("{column} hash is not valid hex: {value:?}"),
        ));
    }
    // Lowercase so a hash pasted from `sha256sum` and one from a tool that
    // prints uppercase compare equal.
    Ok(Some(value.to_ascii_lowercase()))
}

/// Split one manifest line into fields, honouring `"..."` and `'...'`.
///
/// Rules, deliberately minimal:
/// * A `#` at the start of a token begins a comment that runs to end of line
///   (a `#` inside a token is literal, so `game#1.rom` needs no quoting).
/// * Double quotes allow `\"` and `\\`; single quotes are literal, no escapes
///   (a Windows path in single quotes needs no backslash doubling).
/// * Unterminated quotes are an error — silently swallowing the rest of a line
///   is how a manifest starts patching the wrong file.
fn tokenize(line: &str, line_no: usize) -> Result<Vec<String>, RomPatchError> {
    let chars: Vec<char> = line.chars().collect();
    let mut fields: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < chars.len() {
        // Skip whitespace between fields.
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        // Comment: only at a token start, so it never eats a filename.
        if chars[i] == '#' {
            break;
        }

        let quote = chars[i];
        let mut field = String::new();
        if quote == '"' || quote == '\'' {
            i += 1;
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                if c == '\\' && quote == '"' && i + 1 < chars.len() {
                    // Inside double quotes, `\"` and `\\` are the useful escapes.
                    let next = chars[i + 1];
                    if next == '"' || next == '\\' {
                        field.push(next);
                        i += 2;
                        continue;
                    }
                }
                if c == quote {
                    closed = true;
                    i += 1;
                    break;
                }
                field.push(c);
                i += 1;
            }
            if !closed {
                return Err(err(line_no, format!("unterminated {quote} quote in a manifest line")));
            }
            if field.is_empty() {
                return Err(err(line_no, "empty quoted path"));
            }
        } else {
            while i < chars.len() && !chars[i].is_whitespace() {
                field.push(chars[i]);
                i += 1;
            }
        }
        fields.push(field);
    }

    Ok(fields)
}

/// Parse manifest text into validated entries.
///
/// Line numbers count every line, comments and blanks included, so an error
/// message points at the line the user sees in their editor.
pub fn parse_manifest(text: &str) -> Result<Vec<ManifestEntry>, RomPatchError> {
    let mut entries = Vec::new();

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let fields = tokenize(raw.trim(), line_no)?;
        if fields.is_empty() {
            continue; // blank line or comment-only line
        }
        if fields.len() > 4 {
            return Err(err(
                line_no,
                format!(
                    "expected SOURCE PATCH [AFTER] [BEFORE], got {} fields: {:?}",
                    fields.len(),
                    fields
                ),
            ));
        }
        if fields.len() < 2 {
            return Err(err(
                line_no,
                format!(
                    "expected SOURCE PATCH [AFTER] [BEFORE], got only {:?} — a job needs both a source and a patch",
                    fields[0]
                ),
            ));
        }

        // Both hash columns are optional, so `get()` and not indexing: a plain
        // two-field line is the most common manifest line there is.
        let expect_after = fields
            .get(2)
            .map(|h| validate_hash(h, "output", line_no))
            .transpose()?
            .flatten();
        let expect_before = fields
            .get(3)
            .map(|h| validate_hash(h, "source", line_no))
            .transpose()?
            .flatten();

        entries.push(ManifestEntry {
            source: PathBuf::from(&fields[0]),
            patch: PathBuf::from(&fields[1]),
            expect_after,
            expect_before,
            line: line_no,
        });
    }

    if entries.is_empty() {
        return Err(RomPatchError::Manifest {
            line: 0,
            reason: "manifest contains no jobs (all lines blank or comments)".to_string(),
        });
    }

    Ok(entries)
}

/// Read and parse a manifest, resolving relative paths against the manifest's
/// own directory.
pub fn load_manifest(path: &Path) -> Result<Vec<ManifestEntry>, RomPatchError> {
    let text = fs::read_to_string(path).map_err(|e| {
        RomPatchError::Manifest {
            line: 0,
            reason: format!("could not read manifest {:?}: {e}", path),
        }
    })?;

    let base = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    let mut entries = parse_manifest(&text)?;

    for entry in &mut entries {
        entry.source = resolve(&base, &entry.source);
        entry.patch = resolve(&base, &entry.patch);
    }
    Ok(entries)
}

/// Absolute paths pass through; relative ones resolve against `base`.
///
/// The `.` and `..` components are collapsed **lexically** (no syscalls, no
/// symlink resolution). WHY: joining a manifest's directory onto `../roms/x.rom`
/// yields `lists/../roms/x.rom`, which opens fine but looks awful in a results
/// table and in an error message — and "which file am I about to patch?" is
/// exactly the question a table is answering. `canonicalize()` was not used: it
/// resolves symlinks and requires the file to exist, so it would break manifests
/// that name an output, and would silently retarget a symlinked collection.
fn resolve(base: &Path, p: &Path) -> PathBuf {
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    };
    normalize(&joined)
}

/// Lexical `.` / `..` collapse.
fn normalize(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut out: Vec<std::ffi::OsString> = Vec::new();
    let mut rooted = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => {
                rooted = true;
                out.clear();
            }
            Component::Prefix(p) => out.push(p.as_os_str().to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Pop a real component when there is one. At the root there is
                // nothing above it, so `/a/../../b` is `/b` (what open(2) does).
                // On a relative path, pop a `..` too (`a/../../b` is `../b`), and
                // when the stack runs out, keep the extra `..` the user wrote.
                let top = out.last().map(|s| s.to_string_lossy().into_owned());
                match top.as_deref() {
                    Some(s) if s != ".." => {
                        out.pop();
                    }
                    Some(_) => {
                        // A `..` on the stack: cancel it against this one, except
                        // at the root where a `..` cannot exist.
                        if rooted {
                            // Root-anchored: `..` at the root is a no-op.
                        } else {
                            out.pop();
                        }
                    }
                    None => {
                        if !rooted {
                            out.push(std::ffi::OsString::from(".."));
                        }
                        // rooted: `/..` == `/`, so nothing to add
                    }
                }
            }
            Component::Normal(s) => out.push(s.to_os_string()),
        }
    }

    let mut result = if rooted {
        PathBuf::from(std::path::MAIN_SEPARATOR_STR)
    } else {
        PathBuf::new()
    };
    for part in out {
        result.push(part);
    }
    result
}

#[cfg(test)]
mod normalize_tests {
    use super::*;

    #[test]
    fn collapses_dot_and_dotdot_lexically() {
        assert_eq!(
            normalize(Path::new("/a/lists/../roms/x.rom")),
            PathBuf::from("/a/roms/x.rom")
        );
        assert_eq!(normalize(Path::new("a/./b")), PathBuf::from("a/b"));
        assert_eq!(normalize(Path::new("a/b/../c")), PathBuf::from("a/c"));
        // Nothing to pop: the leading `..` survives, it is part of the caller's path.
        assert_eq!(normalize(Path::new("../x.bin")), PathBuf::from("../x.bin"));
        // Rooted paths cannot escape the root.
        assert_eq!(normalize(Path::new("/a/../../b")), PathBuf::from("/b"));
    }

    #[test]
    fn resolve_is_relative_to_the_manifest_dir() {
        assert_eq!(
            resolve(Path::new("/lists"), Path::new("../roms/x.rom")),
            PathBuf::from("/roms/x.rom")
        );
        assert_eq!(
            resolve(Path::new("/lists"), Path::new("/abs/y.rom")),
            PathBuf::from("/abs/y.rom")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_two_field_lines() {
        let e = parse_manifest("game.rom update.xd3\n").unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].source, PathBuf::from("game.rom"));
        assert_eq!(e[0].patch, PathBuf::from("update.xd3"));
        assert!(e[0].expect_after.is_none());
        assert!(e[0].expect_before.is_none());
        assert_eq!(e[0].line, 1);
    }

    #[test]
    fn quotes_allow_spaces_in_redump_names() {
        let text = "\"Final Fantasy VI (USA).sfc\" 'ff6 patch.bps' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        let e = parse_manifest(text).unwrap();
        assert_eq!(e[0].source, PathBuf::from("Final Fantasy VI (USA).sfc"));
        assert_eq!(e[0].patch, PathBuf::from("ff6 patch.bps"));
        assert!(e[0].expect_after.is_some());
    }

    #[test]
    fn dash_is_a_placeholder_and_hex_is_lowercased() {
        let text = "a.rom b.xd3 - 3C9D0000000000000000000000000000000000000000000000000000000000AB\n";
        let e = parse_manifest(text).unwrap();
        assert!(e[0].expect_after.is_none(), "'-' must mean no hash");
        assert_eq!(
            e[0].expect_before.as_deref(),
            Some("3c9d0000000000000000000000000000000000000000000000000000000000ab")
        );
    }

    #[test]
    fn comments_and_blank_lines_are_skipped_and_numbering_survives() {
        let text = "# header\n\n  # indented comment\ngame.rom p.bps\n# trailer\n";
        let e = parse_manifest(text).unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].line, 4, "line numbers must match the editor");
    }

    #[test]
    fn hash_inside_a_filename_is_not_a_comment() {
        let e = parse_manifest("game#1.rom p#1.bps\n").unwrap();
        assert_eq!(e[0].source, PathBuf::from("game#1.rom"));
    }

    #[test]
    fn reports_the_bad_line_for_a_truncated_hash() {
        let text = "a.rom p.bps\nb.rom q.bps abc123\n";
        let err = parse_manifest(text).unwrap_err();
        match err {
            RomPatchError::Manifest { line, reason } => {
                assert_eq!(line, 2);
                assert!(reason.contains("output"), "{reason}");
                assert!(reason.contains("64 hex"), "{reason}");
            }
            other => panic!("expected a manifest error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_too_many_fields_and_unterminated_quotes() {
        let e = parse_manifest("a.rom p.bps - - extra\n").unwrap_err();
        assert!(matches!(e, RomPatchError::Manifest { line: 1, .. }));
        let e = parse_manifest("\"a.rom p.bps\n").unwrap_err();
        assert!(matches!(e, RomPatchError::Manifest { line: 1, .. }));
        // A lone field is a usage error, not a job.
        let e = parse_manifest("only-this\n").unwrap_err();
        assert!(matches!(e, RomPatchError::Manifest { line: 1, .. }));
    }

    #[test]
    fn empty_manifest_is_an_error_not_an_empty_run() {
        let e = parse_manifest("# nothing here\n\n").unwrap_err();
        assert!(matches!(e, RomPatchError::Manifest { line: 0, .. }));
    }

    /// This repo is authored on Windows/WSL, so a manifest written in Notepad++
    /// will arrive with CRLF endings. Pinned so a `\r` can never become part of a
    /// filename (which would fail with a confusing "file not found" for a file that
    /// plainly exists).
    #[test]
    fn crlf_manifest_lines_are_accepted() {
        // 6 + 56 + 2 = exactly 64 hex chars. (The first version of this literal was
        // 67 chars, and the parser rejected it — the validation doing its job.)
        let hash = format!("abcdef{}ab", "0".repeat(56));
        assert_eq!(hash.len(), 64);
        let text = format!(
            "game.rom p.bps\r\n# comment\r\n\"a file.rom\" p.bps - {hash}\r\n"
        );
        let e = parse_manifest(&text).unwrap();
        assert_eq!(e.len(), 2);
        assert!(
            !e[0].patch.to_string_lossy().contains('\r'),
            "a carriage return leaked into a path: {:?}",
            e[0].patch
        );
        assert_eq!(e[1].expect_before.as_deref(), Some(hash.as_str()));
    }

    #[test]
    fn relative_paths_resolve_against_the_manifest_directory() {
        let dir = std::env::temp_dir().join("rompatch_manifest_resolve");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let list = dir.join("list.txt");
        fs::write(&list, "roms/game.rom patches/p.xd3\n/abs/keep.bin k.xd3\n").unwrap();

        let entries = load_manifest(&list).unwrap();
        assert_eq!(entries[0].source, dir.join("roms/game.rom"));
        assert_eq!(entries[0].patch, dir.join("patches/p.xd3"));
        assert_eq!(
            entries[1].source,
            PathBuf::from("/abs/keep.bin"),
            "absolute paths must pass through untouched"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
