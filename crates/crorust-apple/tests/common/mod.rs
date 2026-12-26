/// Builds a minimal valid 4096-byte 64-bit little-endian Mach-O binary (`__TEXT` + `__LINKEDIT`)
/// for the given `filetype` (e.g. `2` for `MH_EXECUTE`, `6` for `MH_DYLIB`).
#[allow(dead_code)]
pub fn build_minimal_macho64_binary(filetype: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
    buf[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
    buf[8..12].copy_from_slice(&3u32.to_le_bytes()); // CPU_SUBTYPE_X86_64_ALL
    buf[12..16].copy_from_slice(&filetype.to_le_bytes());
    buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds
    buf[20..24].copy_from_slice(&144u32.to_le_bytes()); // sizeofcmds
                                                        // LC_SEGMENT_64 __TEXT
    buf[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    buf[36..40].copy_from_slice(&72u32.to_le_bytes());
    buf[40..46].copy_from_slice(b"__TEXT");
    buf[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    buf[64..72].copy_from_slice(&4096u64.to_le_bytes());
    buf[80..88].copy_from_slice(&4096u64.to_le_bytes());
    buf[88..92].copy_from_slice(&5u32.to_le_bytes());
    buf[92..96].copy_from_slice(&5u32.to_le_bytes());
    // LC_SEGMENT_64 __LINKEDIT
    buf[104..108].copy_from_slice(&0x19u32.to_le_bytes());
    buf[108..112].copy_from_slice(&72u32.to_le_bytes());
    buf[112..122].copy_from_slice(b"__LINKEDIT");
    buf[128..136].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    buf[136..144].copy_from_slice(&4096u64.to_le_bytes());
    buf[144..152].copy_from_slice(&4096u64.to_le_bytes());
    buf[160..164].copy_from_slice(&1u32.to_le_bytes());
    buf[164..168].copy_from_slice(&1u32.to_le_bytes());
    buf
}
