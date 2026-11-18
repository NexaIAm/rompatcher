//! Build script for xdelta3-sys.
//!
//! WHAT THIS DOES
//! ==============
//! Compiles the vendored xdelta3 3.2.2 C library (vendor/xdelta3/xdelta3.c) into a
//! static lib (libxdelta3.a) with the SECONDARY COMPRESSION = LZMA enabled, so that
//! `xd3_encode_memory()` produces the same kind of .xd3 the scene's tools produce
//! (LZMA-compressed data/inst/addr sections — see DESIGN.md 4c research: rxdelta,
//! our decoder, supports *only* the LZMA secondary, so this is the one that matters).
//!
//! THE DEFINES (measured from xdelta3 3.2.2's own CMakeLists.txt, library-target
//! section, lines ~407-414 — not invented):
//!   REGRESSION_TEST=0   -> xdelta3-test.h is never compiled (no test main, no bloat)
//!   SECONDARY_DJW=1     -> DJW compiles (the CLI binary builds do this; harmless)
//!   SECONDARY_FGK=0     -> FGK compiled out
//!   SECONDARY_LZMA=1    -> THE POINT: lzma_sec_type exists for the encoder
//!   XD3_MAIN=0          -> xdelta3-main.h is never compiled. That drags in the
//!                          whole CLI, xdelta3-blkcache.h, armor, and a BLAKE3
//!                          dependency — none of which we need. Verified in
//!                          xdelta3.c:693 `#if XD3_MAIN || ... XD3_INCLUDE_MAIN`.
//!   XD3_DEBUG=0         -> production
//!
//! THE ABI (verified against xdelta3.h's own XD3_STATIC_ASSERT lines 192-197 and
//! the usize_t/xoff_t typedef blocks, and against the generated build/config.h of a
//! real cmake build of the same tarball):
//!   usize_t = unsigned long (8 bytes) when XD3_USE_LARGESIZET=1 and
//!   SIZEOF_UNSIGNED_LONG=8; xoff_t = 8 bytes. xdelta3.h *asserts* these at compile
//!   time, so a wrong value here is a compile error, not silent corruption.
//!   We probe the four SIZEOF_* values with the same tiny C program xdelta3's own
//!   configure script compiles — that keeps host==target values even when cc is a
//!   cross-compiler, which autocfg (Rust-side) would not guarantee.
//!
//! LZMA LINKAGE (the spike question, answered by lzma-sys' build.rs + Cargo docs):
//!   xdelta3-lzma.h does `#include <lzma.h>`. The vendored lzma-sys 0.1.20 declares
//!   `links = "lzma"`; when built with the `static` feature (which rxdelta's xz2
//!   dependency does) its build script compiles the vendored xz 5.2 liblzma from
//!   source into OUT_DIR as liblzma.a, and prints `cargo:root=<OUT_DIR>` +
//!   `cargo:include=<xz api dir>`. Cargo re-exports those to the build scripts of
//!   crates that depend on it as DEP_LZMA_ROOT / DEP_LZMA_INCLUDE, and emits
//!   `-l static=liblzma` + `-L <root>` when linking.
//!   => We need NO system liblzma: we reuse the exact liblzma.a that rxdelta's own
//!   decoder already links. This is a dependency-ordering trick, not a guarantee, so
//!   the spike's acceptance gate is `cargo test` — a link failure surfaces there,
//!   not in a shipping build. Fallback ladder if the spike fails: pkg-config against
//!   system liblzma (5.8.4 present here), then vendor xz sources directly.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=vendor/xdelta3");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    // ------------------------------------------------------------------
    // 1. Native type sizes (the usize_t/xoff_t ABI). Probed with C, like
    //    xdelta3's configure does, so values match the compiler we build with.
    // ------------------------------------------------------------------
    let (sz_size_t, sz_uint, sz_ulong, sz_ullong) = probe_native_sizes(&out_dir);

    // ------------------------------------------------------------------
    // 2. Locate liblzma (headers + static archive).
    //    Primary: reuse the liblzma.a built by lzma-sys (via xz2, via rxdelta).
    //    Fallback: pkg-config against a system liblzma.
    // ------------------------------------------------------------------
    let lzma_include = locate_liblzma();

    // ------------------------------------------------------------------
    // 3. Compile the vendored C.
    // ------------------------------------------------------------------
    let mut build = cc::Build::new();
    build
        .file("vendor/xdelta3/xdelta3.c")
        .include("vendor/xdelta3")
        // xdelta3 3.2.2's library target uses C99 (CMakeLists xd3_configure_target).
        .std("c99")
        .define("REGRESSION_TEST", Some("0"))
        .define("SECONDARY_DJW", Some("1"))
        .define("SECONDARY_FGK", Some("0"))
        .define("SECONDARY_LZMA", Some("1"))
        .define("XD3_MAIN", Some("0"))
        .define("XD3_DEBUG", Some("0"))
        .define("HAVE_LZMA_H", Some("1"))
        // cc::Build::define takes `impl Into<Option<&str>>`, so plain &str values.
        .define("SIZEOF_SIZE_T", sz_size_t.as_str())
        .define("SIZEOF_UNSIGNED_INT", sz_uint.as_str())
        .define("SIZEOF_UNSIGNED_LONG", sz_ulong.as_str())
        .define("SIZEOF_UNSIGNED_LONG_LONG", sz_ullong.as_str())
        // xdelta3.h's own defaults, stated explicitly so this build's intent is
        // readable next to the CMake reference above.
        .define("XD3_USE_LARGEFILE64", Some("1"))
        .define("XD3_USE_LARGESIZET", Some("1"))
        // Vendored C, not our code: don't fail the build on upstream warnings.
        .warnings(false);

    if let Some(dir) = lzma_include {
        build.include(dir);
    }

    build.compile("xdelta3");
}

/// Compile + run a 6-line C program that prints sizeof(size_t), sizeof(unsigned int),
/// sizeof(unsigned long), sizeof(unsigned long long). Same measurement xdelta3's
/// configure script performs; xdelta3.h then *asserts* these against the real compiler
/// via XD3_STATIC_ASSERT, so a mismatch is a compile error.
fn probe_native_sizes(out_dir: &Path) -> (String, String, String, String) {
    let src = out_dir.join("xd3_sizes_probe.c");
    let exe = out_dir.join("xd3_sizes_probe");
    fs::write(
        &src,
        r#"#include <stdio.h>
#include <stddef.h>
int main(void) {
    printf("%d %d %d %d\n",
           (int)sizeof(size_t), (int)sizeof(unsigned int),
           (int)sizeof(unsigned long), (int)sizeof(unsigned long long));
    return 0;
}
"#,
    )
    .expect("write size probe source");

    let cc = cc::Build::new().get_compiler();
    // cc 1.11 replaced the deprecated Tool::env() slice with get_envs(), which
    // returns an opaque iterator; collect it so Command::envs can take it.
    let cc_env: Vec<_> = cc.get_envs().collect();
    let status = Command::new(cc.path())
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .envs(cc_env)
        .status()
        .expect("run compiler for size probe");
    assert!(status.success(), "size probe failed to compile");

    let out = Command::new(&exe).output().expect("run size probe");
    assert!(out.status.success(), "size probe failed to run");
    let text = String::from_utf8(out.stdout).expect("size probe output");
    let nums: Vec<&str> = text.split_whitespace().collect();
    assert_eq!(nums.len(), 4, "unexpected size probe output: {text}");
    (
        nums[0].to_string(),
        nums[1].to_string(),
        nums[2].to_string(),
        nums[3].to_string(),
    )
}

/// Find liblzma for compiling xdelta3-lzma.h (`#include <lzma.h>`) and for linking.
///
/// Returns the include directory. Link directives for the primary route must be
/// emitted by *us* because the archive comes from another crate's OUT_DIR.
fn locate_liblzma() -> Option<PathBuf> {
    // Primary: the liblzma.a that lzma-sys builds for rxdelta's decoder.
    // `links = "lzma"` + `cargo:root` / `cargo:include` => these env vars.
    // Empirically (verified against a real build of lzma-sys 0.1.20): its build script
    // prints `cargo:root=<out dir>` and `cargo:include=<xz api dir>`, its cc call writes
    // `liblzma.a` into that root, and `links = "lzma"` makes Cargo re-emit
    //   cargo:rustc-link-lib=static=lzma + cargo:rustc-link-search=native=<root>
    // for every dependent when LINKING. So we must NOT duplicate those (a duplicate
    // `-l lzma` is harmless but confusing); we only need the *include* path to compile
    // xdelta3-lzma.h's `#include <lzma.h>`.
    if let (Ok(root), Ok(include)) = (
        env::var("DEP_LZMA_ROOT"),
        env::var("DEP_LZMA_INCLUDE"),
    ) {
        // Verify the archive is really there before claiming the route works; a stale
        // env var from a half-built graph should fall through to pkg-config.
        let a = Path::new(&root).join("liblzma.a");
        if a.exists() && Path::new(&include).join("lzma.h").exists() {
            // -lm: the CMake recipe for xdelta3 links `m` on UNIX targets
            // (xd3_configure_target). Cheap insurance for any math use in liblzma.
            println!("cargo:rustc-link-lib=dylib=m");
            return Some(PathBuf::from(include));
        }
        println!(
            "cargo:warning=DEP_LZMA_ROOT={root} has no liblzma.a (or lzma.h in \
             DEP_LZMA_INCLUDE); falling back to pkg-config liblzma"
        );
    }

    // Fallback (spike ladder #2): system liblzma. probe() prints the
    // link/include metadata itself.
    match pkg_config::Config::new().probe("liblzma") {
        Ok(lib) => lib.include_paths.first().cloned(),
        Err(e) => panic!(
            "xdelta3-sys: no liblzma found. Set up the lzma-sys dependency route \
             (DEP_LZMA_ROOT) or install liblzma + pkg-config. pkg-config said: {e}"
        ),
    }
}
