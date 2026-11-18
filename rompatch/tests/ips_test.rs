#[cfg(test)]
mod tests {
    use rompatch::{apply, detect_format, PatchFormat};

    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join("rompatch_test");
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    /// Create an IPS patch file from source and target bytes using Flips.
    fn create_ips_patch(source: &[u8], target: &[u8], out_path: &std::path::Path) {
        let mut builder = flips::IpsBuilder::new();
        builder.source(source).target(target);
        let patch = builder.build().expect("failed to create IPS patch");
        std::fs::write(out_path, patch.as_ref()).expect("failed to write patch");
    }

    #[test]
    fn test_detect_format_ips() {
        let dir = temp_dir();
        let source = b"Hello, world! This is a test source ROM.";
        let target = b"Hello, world! This is a TEST target ROM.";
        let patch_path = dir.join("detect_test.ips");

        create_ips_patch(source, target, &patch_path);

        let format = detect_format(&patch_path).unwrap();
        assert_eq!(format, PatchFormat::Ips);
    }

    #[test]
    fn test_apply_ips_full_roundtrip() {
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
        let source_file = dir.join("full_source.rom");
        std::fs::write(&source_file, &source_bytes).unwrap();

        // Create IPS patch
        let patch_path = dir.join("full_patch.ips");
        create_ips_patch(&source_bytes, &target_bytes, &patch_path);

        // Apply with rompatch
        let out_path = dir.join("full_output.rom");
        let report = apply(&source_file, &patch_path, &out_path).unwrap();

        assert_eq!(report.format, PatchFormat::Ips);
        // IPS has no CRC, so source_verified should be false
        assert!(!report.source_verified);

        // Verify output matches target
        let output = std::fs::read(&out_path).unwrap();
        assert_eq!(output, target_bytes);

        // Cleanup
        let _ = std::fs::remove_file(&source_file);
        let _ = std::fs::remove_file(&patch_path);
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn test_apply_ips_grow() {
        let dir = temp_dir();

        // Create a 500-byte source ROM
        let source_bytes: Vec<u8> = (0..500).map(|i| (i % 256) as u8).collect();

        // Create a target that's LONGER (grow test)
        let mut target_bytes = source_bytes.clone();
        target_bytes.extend((500..1000).map(|i| ((i * 3) % 256) as u8));

        // Write source file
        let source_file = dir.join("grow_source.rom");
        std::fs::write(&source_file, &source_bytes).unwrap();

        // Create IPS patch
        let patch_path = dir.join("grow_patch.ips");
        create_ips_patch(&source_bytes, &target_bytes, &patch_path);

        // Apply with rompatch
        let out_path = dir.join("grow_output.rom");
        let report = apply(&source_file, &patch_path, &out_path).unwrap();

        assert_eq!(report.format, PatchFormat::Ips);

        // Verify output matches target (should be 1000 bytes)
        let output = std::fs::read(&out_path).unwrap();
        assert_eq!(output, target_bytes);
        assert_eq!(output.len(), 1000);

        // Cleanup
        let _ = std::fs::remove_file(&source_file);
        let _ = std::fs::remove_file(&patch_path);
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn test_apply_ips_modify() {
        let dir = temp_dir();

        // Create a 1000-byte source ROM
        let source_bytes: Vec<u8> = (0..1000).map(|i| (i % 256) as u8).collect();

        // Create a target with modifications (same size)
        let mut target_bytes = source_bytes.clone();
        target_bytes[0] = 0xAA;    // Change first byte
        target_bytes[999] = 0xBB;  // Change last byte
        target_bytes[500] = 0xCC;  // Change middle byte

        // Write source file
        let source_file = dir.join("mod_source.rom");
        std::fs::write(&source_file, &source_bytes).unwrap();

        // Create IPS patch
        let patch_path = dir.join("mod_patch.ips");
        create_ips_patch(&source_bytes, &target_bytes, &patch_path);

        // Apply with rompatch
        let out_path = dir.join("mod_output.rom");
        let report = apply(&source_file, &patch_path, &out_path).unwrap();

        assert_eq!(report.format, PatchFormat::Ips);

        // Verify output matches target
        let output = std::fs::read(&out_path).unwrap();
        assert_eq!(output, target_bytes);

        // Cleanup
        let _ = std::fs::remove_file(&source_file);
        let _ = std::fs::remove_file(&patch_path);
        let _ = std::fs::remove_file(&out_path);
    }
}
