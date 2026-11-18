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
}
