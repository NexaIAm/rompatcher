#[cfg(test)]
mod tests {
    use rompatch::{apply, detect_format, PatchFormat};

    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join("rompatch_test");
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    /// Create a BPS patch file from source and target bytes using Flips.
    fn create_bps_patch(source: &[u8], target: &[u8], out_path: &std::path::Path) {
        let mut builder = flips::BpsLinearBuilder::new();
        builder.source(source).target(target);
        let patch = builder.build().expect("failed to create BPS patch");
        std::fs::write(out_path, patch.as_ref()).expect("failed to write patch");
    }

    #[test]
    fn test_detect_format_bps() {
        let dir = temp_dir();
        let source = b"Hello, world! This is a test source ROM.";
        let target = b"Hello, world! This is a TEST target ROM.";
        let patch_path = dir.join("test.bps");

        create_bps_patch(source, target, &patch_path);

        let format = detect_format(&patch_path).unwrap();
        assert_eq!(format, PatchFormat::Bps);
    }

    #[test]
    fn test_apply_bps_full_roundtrip() {
        let dir = temp_dir();

        // Create a 1000-byte source ROM
        let source_bytes: Vec<u8> = (0..1000).map(|i| (i % 256) as u8).collect();

        // Create a target with some modifications
        let mut target_bytes = source_bytes.clone();
        target_bytes[100] = 0xFF;
        target_bytes[200] = 0x00;
        target_bytes[500] = 0xAB;
        target_bytes[999] = 0xCD;

        // Write source file
        let source_file = dir.join("source.rom");
        std::fs::write(&source_file, &source_bytes).unwrap();

        // Create BPS patch
        let patch_path = dir.join("roundtrip.bps");
        create_bps_patch(&source_bytes, &target_bytes, &patch_path);

        // Apply with rompatch
        let out_path = dir.join("output.rom");
        let report = apply(&source_file, &patch_path, &out_path).unwrap();

        assert_eq!(report.format, PatchFormat::Bps);
        assert!(report.source_verified);

        // Verify output matches target
        let output = std::fs::read(&out_path).unwrap();
        assert_eq!(output, target_bytes);

        // Cleanup
        let _ = std::fs::remove_file(&source_file);
        let _ = std::fs::remove_file(&patch_path);
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn test_crc_verification() {
        let dir = temp_dir();
        
        // Create a 1000-byte source ROM
        let source_bytes: Vec<u8> = (0..1000).map(|i| (i % 256) as u8).collect();
        
        // Create a target with some modifications
        let mut target_bytes = source_bytes.clone();
        target_bytes[100] = 0xFF;
        
        // Write source file
        let source_file = dir.join("crc_source.rom");
        std::fs::write(&source_file, &source_bytes).unwrap();
        
        // Create BPS patch
        let patch_path = dir.join("crc_test.bps");
        create_bps_patch(&source_bytes, &target_bytes, &patch_path);
        
        // Read the patch and extract the stored CRC
        let patch_bytes = std::fs::read(&patch_path).unwrap();
        let stored_crc = u32::from_le_bytes(
            patch_bytes[patch_bytes.len() - 12..patch_bytes.len() - 8].try_into().unwrap(),
        );
        
        // Compute CRC32 of source
        let computed_crc = crc32fast::hash(&source_bytes);
        
        eprintln!("Stored CRC: {:08X}", stored_crc);
        eprintln!("Computed CRC: {:08X}", computed_crc);
        
        assert_eq!(stored_crc, computed_crc, "CRC mismatch!");
        
        // Now corrupt the source and verify it fails
        let corrupt_source = dir.join("crc_corrupt.rom");
        let mut corrupt_bytes = source_bytes.clone();
        corrupt_bytes[500] = 0xFF; // Corrupt a middle byte
        std::fs::write(&corrupt_source, &corrupt_bytes).unwrap();
        
        // Apply should fail with SourceCrcMismatch
        let out_path = dir.join("crc_output.rom");
        let result = apply(&corrupt_source, &patch_path, &out_path);
        
        assert!(result.is_err(), "Expected CRC verification to fail!");
        
        // Cleanup
        let _ = std::fs::remove_file(&source_file);
        let _ = std::fs::remove_file(&corrupt_source);
        let _ = std::fs::remove_file(&patch_path);
        let _ = std::fs::remove_file(&out_path);
    }

    // -----------------------------------------------------------------------
    // 2026-12-03: pre-flight source-CRC reader + the GUI's "Apply Anyway" gate.
    // -----------------------------------------------------------------------

    /// The pre-flight reader must return exactly the CRC `apply_bps` checks:
    /// a GUI verdict built on it can never disagree with the apply-time
    /// decision.
    #[test]
    fn test_expected_source_crc_matches_the_apply_time_check() {
        let dir = temp_dir();
        let source: Vec<u8> = (0..300).map(|i| (i % 251) as u8).collect();
        let mut target = source.clone();
        target[42] ^= 0xFF;
        let patch_path = dir.join("preflight.bps");
        create_bps_patch(&source, &target, &patch_path);

        // The footer promises the source's CRC32...
        assert_eq!(
            rompatch::bps::expected_source_crc(&patch_path).unwrap(),
            Some(crc32fast::hash(&source)),
            "pre-flight CRC must equal the source's actual CRC32"
        );

        // ...and a wrong source is refused with exactly that promise named.
        let wrong = dir.join("preflight_wrong.rom");
        std::fs::write(&wrong, vec![7u8; 300]).unwrap();
        let out = dir.join("preflight_out.rom");
        let err = apply(&wrong, &patch_path, &out).expect_err("wrong source must fail");
        match &err {
            rompatch::RomPatchError::SourceCrcMismatch { expected, .. } => {
                assert_eq!(Some(*expected), rompatch::bps::expected_source_crc(&patch_path).unwrap());
            }
            other => panic!("expected SourceCrcMismatch, got {other:?}"),
        }

        let _ = std::fs::remove_file(&patch_path);
        let _ = std::fs::remove_file(&wrong);
    }

    /// A file too short to carry the 12-byte BPS footer reports `None`, not an
    /// error — "cannot know" and "cannot read" are different answers.
    #[test]
    fn test_expected_source_crc_short_patch_is_none() {
        let dir = temp_dir();
        let short = dir.join("short.bps");
        std::fs::write(&short, b"BPS1short").unwrap(); // 9 bytes: no room for a footer
        assert_eq!(rompatch::bps::expected_source_crc(&short).unwrap(), None);
        let _ = std::fs::remove_file(&short);
    }

    /// 2026-12-03 research finding, pinned by a test: **BPS has no "Apply
    /// Anyway"**, and no amount of footer-forging on our side can create one.
    ///
    /// The attempt someone would naturally make: rewrite the patch footer's
    /// source-CRC to match the wrong ROM (and fix up the patch's own trailing
    /// CRC, which covers the footer) so `apply_bps`'s own gate passes. It does
    /// pass — and the flips C core then refuses anyway, because it validates
    /// the **output** CRC after decoding, and the safe Rust wrapper hardcodes
    /// `accept_wrong_input = false`. The decoder is the floor. That is why
    /// `ApplyOptions` has no source-mismatch waiver: it could only downgrade
    /// the error message.
    #[test]
    fn test_bps_decoder_floor_refuses_a_forged_footer() {
        let dir = temp_dir();
        let source: Vec<u8> = (0..512).map(|i| (i % 253) as u8).collect();
        let mut target = source.clone();
        for b in target.iter_mut().skip(200).take(20) {
            *b ^= 0xFF;
        }
        let patch_path = dir.join("forged.bps");
        create_bps_patch(&source, &target, &patch_path);

        // Forge: point the footer's source CRC at the wrong ROM instead...
        let wrong: Vec<u8> = vec![0u8; 512];
        let mut patch_bytes = std::fs::read(&patch_path).unwrap();
        let len = patch_bytes.len();
        patch_bytes[len - 12..len - 8].copy_from_slice(&crc32fast::hash(&wrong).to_le_bytes());
        // ...and repair the patch's own trailing CRC (it covers everything
        // except its own 4 bytes, so it must be recomputed after the edit).
        let fixed_crc = crc32fast::hash(&patch_bytes[..len - 4]);
        patch_bytes[len - 4..len].copy_from_slice(&fixed_crc.to_le_bytes());
        std::fs::write(&patch_path, &patch_bytes).unwrap();

        // Our own source gate now passes (the footer promises the wrong ROM's
        // CRC, and the wrong ROM is what we hand it)...
        assert_eq!(
            rompatch::bps::expected_source_crc(&patch_path).unwrap(),
            Some(crc32fast::hash(&wrong))
        );

        // ...and the decoder still refuses: the output built from a wrong
        // source cannot match the footer's target CRC.
        let wrong_file = dir.join("forged_source.rom");
        std::fs::write(&wrong_file, &wrong).unwrap();
        let out = dir.join("forged_out.rom");
        let err = apply(&wrong_file, &patch_path, &out)
            .expect_err("the decoder floor must refuse a wrong-source BPS");
        assert!(
            matches!(err, rompatch::RomPatchError::Flips(_)),
            "expected the flips decoder refusal, got {err:?}"
        );
        assert!(!out.exists(), "a refused apply must publish nothing");

        let _ = std::fs::remove_file(&patch_path);
        let _ = std::fs::remove_file(&wrong_file);
    }
}
