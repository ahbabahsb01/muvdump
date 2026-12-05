//! Minimal AMD64 PE32+ reader: sections, virtual address mapping and
//! little-endian primitive reads limited to file-backed section data.

use std::path::Path;

pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_pointer: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

impl Section {
    pub fn is_executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }

    pub fn is_readable(&self) -> bool {
        self.characteristics & 0x4000_0000 != 0
    }

    /// Check the virtual span, which can include bytes not backed by the file.
    pub fn contains(&self, rva: u32, len: u32) -> bool {
        let span = self.virtual_size.max(self.raw_size);
        let Some(end) = rva.checked_add(len) else {
            return false;
        };
        let Some(section_end) = self.virtual_address.checked_add(span) else {
            return false;
        };
        rva >= self.virtual_address && end <= section_end
    }
}

pub struct PeImage {
    pub bytes: Vec<u8>,
    pub image_base: u64,
    pub sections: Vec<Section>,
}

impl PeImage {
    pub fn load(path: &Path) -> Result<PeImage, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        PeImage::from_bytes(bytes)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<PeImage, String> {
        let pe = PeImage {
            bytes,
            image_base: 0,
            sections: Vec::new(),
        };
        pe.parse()
    }

    fn parse(mut self) -> Result<PeImage, String> {
        let b = &self.bytes;
        let slice_at = |at: usize, len: usize| -> Result<&[u8], String> {
            let end = at
                .checked_add(len)
                .ok_or_else(|| "PE offset overflow".to_string())?;
            b.get(at..end).ok_or_else(|| "PE truncated".to_string())
        };
        let u16_at = |at: usize| -> Result<u16, String> {
            let s = slice_at(at, 2)?;
            Ok(u16::from_le_bytes([s[0], s[1]]))
        };
        let u32_at = |at: usize| -> Result<u32, String> {
            let s = slice_at(at, 4)?;
            Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        };

        if u16_at(0)? != 0x5A4D {
            return Err("not a PE file (missing MZ)".into());
        }
        let pe_off = u32_at(0x3C)? as usize;
        if pe_off < 0x40 {
            return Err("PE header overlaps the DOS header".into());
        }
        if u32_at(pe_off)? != 0x0000_4550 {
            return Err("not a PE file (missing PE signature)".into());
        }
        let coff = pe_off
            .checked_add(4)
            .ok_or_else(|| "PE header offset overflow".to_string())?;
        slice_at(coff, 20)?;
        let machine = u16_at(coff)?;
        if machine != 0x8664 {
            return Err(format!(
                "unsupported PE machine {machine:#x} (AMD64/x86-64 only)"
            ));
        }
        let num_sections = u16_at(coff + 2)? as usize;
        let opt_size = u16_at(coff + 16)? as usize;
        let opt = coff + 20;
        if opt_size < 112 {
            return Err("PE32+ optional header truncated (at least 112 bytes required)".into());
        }
        slice_at(opt, opt_size)?;
        let magic = u16_at(opt)?;
        if magic != 0x20B {
            return Err(format!(
                "unsupported PE optional header magic {magic:#x} (PE32+ only)"
            ));
        }
        let image_base = u32_at(opt + 24)? as u64 | ((u32_at(opt + 28)? as u64) << 32);
        // The public RVA-to-VA conversion must be safe for every 32-bit RVA.
        image_base
            .checked_add(u64::from(u32::MAX))
            .ok_or_else(|| "PE image base overflows the virtual address space".to_string())?;
        let directory_bytes = (u32_at(opt + 108)? as usize)
            .checked_mul(8)
            .ok_or_else(|| "PE data directory size overflow".to_string())?;
        if directory_bytes > opt_size - 112 {
            return Err("PE data directories exceed the optional header".into());
        }
        let section_table = opt
            .checked_add(opt_size)
            .ok_or_else(|| "PE section table offset overflow".to_string())?;
        let table_size = num_sections
            .checked_mul(40)
            .ok_or_else(|| "PE section table size overflow".to_string())?;
        let table_end = section_table
            .checked_add(table_size)
            .ok_or_else(|| "PE section table range overflow".to_string())?;
        slice_at(section_table, table_size)
            .map_err(|_| "PE section table truncated".to_string())?;
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let at = section_table + i * 40;
            let name_bytes = slice_at(at, 8)?;
            let name = String::from_utf8_lossy(
                &name_bytes[..name_bytes.iter().position(|&c| c == 0).unwrap_or(8)],
            )
            .to_string();
            let section = Section {
                name,
                virtual_size: u32_at(at + 8)?,
                virtual_address: u32_at(at + 12)?,
                raw_size: u32_at(at + 16)?,
                raw_pointer: u32_at(at + 20)?,
                characteristics: u32_at(at + 36)?,
            };
            let raw_end = section
                .raw_pointer
                .checked_add(section.raw_size)
                .ok_or_else(|| format!("PE section '{}' raw range overflows", section.name))?;
            if raw_end as usize > b.len() {
                return Err(format!(
                    "PE section '{}' raw data out of bounds",
                    section.name
                ));
            }
            if section.raw_size != 0 && (section.raw_pointer as usize) < table_end {
                return Err(format!(
                    "PE section '{}' raw data overlaps the headers",
                    section.name
                ));
            }
            section
                .virtual_address
                .checked_add(section.virtual_size.max(section.raw_size))
                .ok_or_else(|| format!("PE section '{}' RVA range overflows", section.name))?;
            sections.push(section);
        }
        // A unique virtual owner keeps file mapping and section permissions consistent.
        let mut virtual_sections: Vec<_> = sections
            .iter()
            .filter(|s| s.virtual_size.max(s.raw_size) != 0)
            .collect();
        virtual_sections.sort_unstable_by_key(|s| s.virtual_address);
        for pair in virtual_sections.windows(2) {
            let end = pair[0].virtual_address + pair[0].virtual_size.max(pair[0].raw_size);
            if pair[1].virtual_address < end {
                return Err(format!(
                    "PE sections '{}' and '{}' have overlapping RVA ranges",
                    pair[0].name, pair[1].name
                ));
            }
        }
        self.image_base = image_base;
        self.sections = sections;
        Ok(self)
    }

    /// Map a file-backed section RVA to a file offset, excluding virtual padding.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        self.raw_range_at_rva(rva).map(|range| range.start)
    }

    fn raw_range_at_rva(&self, rva: u32) -> Option<std::ops::Range<usize>> {
        for s in &self.sections {
            let Some(delta) = rva.checked_sub(s.virtual_address) else {
                continue;
            };
            if delta < s.raw_size {
                s.virtual_address.checked_add(s.raw_size)?;
                let start = s.raw_pointer.checked_add(delta)? as usize;
                let end = s.raw_pointer.checked_add(s.raw_size)? as usize;
                self.bytes.get(start..end)?;
                return Some(start..end);
            }
        }
        None
    }

    /// Map an RVA to a virtual address (image base + RVA).
    pub fn rva_to_va(&self, rva: u32) -> u64 {
        self.image_base.saturating_add(u64::from(rva))
    }

    /// Map a virtual address back to an RVA.
    /// This checks the numeric range only, not whether the RVA is file-backed.
    pub fn va_to_rva(&self, va: u64) -> Option<u32> {
        va.checked_sub(self.image_base)
            .and_then(|r| u32::try_from(r).ok())
    }

    /// Read bytes entirely within one raw section, never across its boundary.
    pub fn bytes_at_rva(&self, rva: u32, len: usize) -> Option<&[u8]> {
        self.bytes.get(self.raw_range_at_rva(rva)?)?.get(..len)
    }

    pub fn u32_at_rva(&self, rva: u32) -> Option<u32> {
        self.bytes_at_rva(rva, 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn i32_at_rva(&self, rva: u32) -> Option<i32> {
        self.u32_at_rva(rva).map(|v| v as i32)
    }

    pub fn u64_at_rva(&self, rva: u32) -> Option<u64> {
        self.bytes_at_rva(rva, 8)
            .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }

    pub fn u64_at_va(&self, va: u64) -> Option<u64> {
        self.u64_at_rva(self.va_to_rva(va)?)
    }

    pub fn u32_at_va(&self, va: u64) -> Option<u32> {
        self.u32_at_rva(self.va_to_rva(va)?)
    }

    pub fn read_cstring_at_rva(&self, rva: u32) -> Option<&str> {
        let rest = self.bytes.get(self.raw_range_at_rva(rva)?)?;
        let end = rest.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&rest[..end]).ok()
    }

    pub fn read_cstring_at_va(&self, va: u64) -> Option<&str> {
        self.read_cstring_at_rva(self.va_to_rva(va)?)
    }

    /// Read a pointer-sized value (PE32+ = 8 bytes).
    pub fn pointer_at_va(&self, va: u64) -> Option<u64> {
        self.u64_at_va(va)
    }

    /// All 8-byte aligned pointer values inside the data sections.
    pub fn scan_pointers(&self, mut visit: impl FnMut(u32, u64) -> bool) -> Option<(u32, u64)> {
        for s in &self.sections {
            if s.is_executable() || !s.is_readable() {
                continue;
            }
            let span = s.virtual_size.min(s.raw_size);
            let Some(end) = s.virtual_address.checked_add(span & !7) else {
                continue;
            };
            for rva in (s.virtual_address..end).step_by(8) {
                if let Some(v) = self.u64_at_rva(rva) {
                    if visit(rva, v) {
                        return Some((rva, v));
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COFF: usize = 0x84;
    const OPT: usize = COFF + 20;
    const SECTION_TABLE: usize = OPT + 240;
    const IMAGE_BASE: u64 = 0x1_4000_0000;

    fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn normal_pe() -> Vec<u8> {
        let mut bytes = vec![0; 0x600];
        put_u16(&mut bytes, 0, 0x5A4D);
        put_u32(&mut bytes, 0x3C, 0x80);
        put_u32(&mut bytes, 0x80, 0x4550);
        put_u16(&mut bytes, COFF, 0x8664);
        put_u16(&mut bytes, COFF + 2, 2);
        put_u16(&mut bytes, COFF + 16, 240);
        put_u16(&mut bytes, COFF + 18, 0x2022);
        put_u16(&mut bytes, OPT, 0x20B);
        bytes[OPT + 24..OPT + 32].copy_from_slice(&IMAGE_BASE.to_le_bytes());
        put_u32(&mut bytes, OPT + 32, 0x1000);
        put_u32(&mut bytes, OPT + 36, 0x200);
        put_u32(&mut bytes, OPT + 56, 0x3000);
        put_u32(&mut bytes, OPT + 60, 0x200);
        put_u32(&mut bytes, OPT + 108, 16);
        bytes[SECTION_TABLE..SECTION_TABLE + 6].copy_from_slice(b".rdata");
        put_u32(&mut bytes, SECTION_TABLE + 8, 0x300);
        put_u32(&mut bytes, SECTION_TABLE + 12, 0x1000);
        put_u32(&mut bytes, SECTION_TABLE + 16, 0x200);
        put_u32(&mut bytes, SECTION_TABLE + 20, 0x200);
        put_u32(&mut bytes, SECTION_TABLE + 36, 0x4000_0040);
        let second = SECTION_TABLE + 40;
        bytes[second..second + 5].copy_from_slice(b".data");
        put_u32(&mut bytes, second + 8, 0x200);
        put_u32(&mut bytes, second + 12, 0x2000);
        put_u32(&mut bytes, second + 16, 0x200);
        put_u32(&mut bytes, second + 20, 0x400);
        put_u32(&mut bytes, second + 36, 0xC000_0040);
        bytes[0x200..0x400].fill(b'A');
        bytes[0x400..0x600].fill(b'B');
        bytes[0x5FF] = 0;
        bytes
    }

    #[test]
    fn reads_normal_amd64_pe32_plus_headers() {
        let pe = PeImage::from_bytes(normal_pe()).unwrap();
        assert_eq!(pe.image_base, IMAGE_BASE);
        assert_eq!(pe.sections.len(), 2);
        assert_eq!(pe.sections[0].name, ".rdata");
        assert_eq!(pe.sections[1].name, ".data");
        assert_eq!(pe.rva_to_offset(0x1000), Some(0x200));
        assert_eq!(pe.rva_to_offset(0x11FF), Some(0x3FF));
        assert_eq!(pe.rva_to_offset(0x2000), Some(0x400));
        assert_eq!(pe.rva_to_va(0x1000), IMAGE_BASE + 0x1000);
        assert_eq!(pe.rva_to_va(u32::MAX), IMAGE_BASE + u64::from(u32::MAX));
        assert_eq!(pe.va_to_rva(IMAGE_BASE + 0x1000), Some(0x1000));
        assert_eq!(pe.va_to_rva(IMAGE_BASE - 1), None);
        assert_eq!(pe.va_to_rva(IMAGE_BASE + u64::from(u32::MAX) + 1), None);
    }

    #[test]
    fn rejects_overlapping_virtual_sections_including_zero_fill() {
        // The first section's raw span ends at 0x1200, virtual padding at 0x1300.
        for second_rva in [0x1000, 0x1100, 0x1200] {
            let mut bytes = normal_pe();
            put_u32(&mut bytes, SECTION_TABLE + 40 + 12, second_rva);
            let err = PeImage::from_bytes(bytes).err().unwrap();
            assert!(
                err.contains(".rdata") && err.contains(".data") && err.contains("overlapping RVA"),
                "{err}"
            );
        }
    }

    #[test]
    fn accepts_touching_or_unordered_disjoint_virtual_sections() {
        let mut bytes = normal_pe();
        put_u32(&mut bytes, SECTION_TABLE + 40 + 12, 0x1300);
        let pe = PeImage::from_bytes(bytes.clone()).unwrap();
        assert_eq!(pe.rva_to_offset(0x1300), Some(0x400));
        assert_eq!(pe.bytes_at_rva(0x11FC, 8), None);

        let first = bytes[SECTION_TABLE..SECTION_TABLE + 40].to_vec();
        bytes.copy_within(SECTION_TABLE + 40..SECTION_TABLE + 80, SECTION_TABLE);
        bytes[SECTION_TABLE + 40..SECTION_TABLE + 80].copy_from_slice(&first);
        let pe = PeImage::from_bytes(bytes).unwrap();
        assert_eq!(pe.rva_to_offset(0x1000), Some(0x200));
        assert_eq!(pe.rva_to_offset(0x1300), Some(0x400));
    }

    #[test]
    fn empty_virtual_sections_do_not_create_overlaps() {
        let mut bytes = normal_pe();
        let second = SECTION_TABLE + 40;
        put_u32(&mut bytes, second + 8, 0);
        put_u32(&mut bytes, second + 12, 0x1100);
        put_u32(&mut bytes, second + 16, 0);
        put_u32(&mut bytes, second + 20, 0);
        bytes.truncate(0x400);
        let pe = PeImage::from_bytes(bytes).unwrap();
        assert_eq!(pe.rva_to_offset(0x1100), Some(0x300));
    }

    #[test]
    fn complete_reads_stay_inside_one_raw_section() {
        let pe = PeImage::from_bytes(normal_pe()).unwrap();
        assert_eq!(pe.bytes_at_rva(0x11FC, 4), Some(&b"AAAA"[..]));
        assert_eq!(pe.bytes_at_rva(0x11FC, 8), None);
        assert_eq!(pe.u64_at_rva(0x11FC), None);
        assert_eq!(pe.u32_at_rva(0x11FE), None);
        assert_eq!(pe.u64_at_va(IMAGE_BASE + 0x11FC), None);
        assert_eq!(pe.u32_at_va(IMAGE_BASE + 0x11FE), None);
        assert_eq!(pe.pointer_at_va(IMAGE_BASE + 0x11FC), None);
        assert_eq!(pe.bytes_at_rva(0x1001, usize::MAX), None);
        assert_eq!(pe.bytes_at_rva(u32::MAX, usize::MAX), None);
        assert_eq!(pe.bytes_at_rva(0x11FF, 0), Some(&[][..]));
    }

    #[test]
    fn virtual_padding_and_unmapped_rvas_have_no_file_bytes() {
        let pe = PeImage::from_bytes(normal_pe()).unwrap();
        assert!(pe.sections[0].contains(0x1200, 1));
        for rva in [0x100, 0xFFF, 0x1200, 0x12FF, 0x1800, 0x2200, u32::MAX] {
            assert_eq!(pe.rva_to_offset(rva), None, "RVA {rva:#x}");
            assert_eq!(pe.bytes_at_rva(rva, 1), None, "RVA {rva:#x}");
            assert_eq!(pe.read_cstring_at_rva(rva), None, "RVA {rva:#x}");
        }
    }

    #[test]
    fn cstrings_require_a_terminator_inside_the_raw_section() {
        let bytes = normal_pe();
        let pe = PeImage::from_bytes(bytes.clone()).unwrap();
        assert_eq!(pe.read_cstring_at_rva(0x11FC), None);
        assert_eq!(pe.read_cstring_at_va(IMAGE_BASE + 0x11FC), None);
        assert_eq!(pe.read_cstring_at_rva(0x21FC), Some("BBB"));
        let mut bytes = bytes;
        bytes[0x3FD..0x400].copy_from_slice(b"ok\0");
        let pe = PeImage::from_bytes(bytes.clone()).unwrap();
        assert_eq!(pe.read_cstring_at_rva(0x11FD), Some("ok"));
        assert_eq!(pe.read_cstring_at_va(IMAGE_BASE + 0x11FD), Some("ok"));
        bytes[0x3FD] = 0xFF;
        let pe = PeImage::from_bytes(bytes).unwrap();
        assert_eq!(pe.read_cstring_at_rva(0x11FD), None);
    }

    #[test]
    fn rejects_other_machine_types_and_pe32() {
        for machine in [0x14C, 0xAA64, 0] {
            let mut bytes = normal_pe();
            put_u16(&mut bytes, COFF, machine);
            let err = PeImage::from_bytes(bytes).err().unwrap();
            assert!(err.contains("AMD64"), "{err}");
        }
        let mut bytes = normal_pe();
        put_u16(&mut bytes, OPT, 0x10B);
        let err = PeImage::from_bytes(bytes).err().unwrap();
        assert!(err.contains("PE32+ only"), "{err}");
    }

    #[test]
    fn rejects_every_truncation_of_headers_and_raw_sections() {
        let bytes = normal_pe();
        for len in 0..bytes.len() {
            assert!(
                PeImage::from_bytes(bytes[..len].to_vec()).is_err(),
                "length {len}"
            );
        }
    }

    #[test]
    fn rejects_short_optional_headers_and_oversized_directory_lists() {
        for size in [0, 2, 31, 111, u16::MAX] {
            let mut bytes = normal_pe();
            put_u16(&mut bytes, COFF + 16, size);
            assert!(
                PeImage::from_bytes(bytes).is_err(),
                "optional header size {size}"
            );
        }
        let mut bytes = normal_pe();
        put_u32(&mut bytes, OPT + 108, 17);
        let err = PeImage::from_bytes(bytes).err().unwrap();
        assert!(err.contains("data directories"), "{err}");
    }

    #[test]
    fn rejects_invalid_pe_offsets_and_section_table_extents() {
        for offset in [0x20, u32::MAX] {
            let mut bytes = normal_pe();
            put_u32(&mut bytes, 0x3C, offset);
            assert!(PeImage::from_bytes(bytes).is_err());
        }
        let mut bytes = normal_pe();
        put_u16(&mut bytes, COFF + 2, u16::MAX);
        let err = PeImage::from_bytes(bytes).err().unwrap();
        assert!(err.contains("section table truncated"), "{err}");
    }

    #[test]
    fn rejects_out_of_bounds_overflowing_and_header_overlapping_raw_data() {
        for (pointer, message) in [
            (0x500, "out of bounds"),
            (u32::MAX - 15, "overflows"),
            (0x100, "overlaps"),
        ] {
            let mut bytes = normal_pe();
            put_u32(&mut bytes, SECTION_TABLE + 20, pointer);
            let err = PeImage::from_bytes(bytes).err().unwrap();
            assert!(err.contains(".rdata") && err.contains(message), "{err}");
        }
    }

    #[test]
    fn rejects_overflowing_virtual_ranges_and_image_bases() {
        let mut bytes = normal_pe();
        put_u32(&mut bytes, SECTION_TABLE + 12, u32::MAX - 15);
        let err = PeImage::from_bytes(bytes).err().unwrap();
        assert!(err.contains("RVA range overflows"), "{err}");
        let mut bytes = normal_pe();
        bytes[OPT + 24..OPT + 32].copy_from_slice(&u64::MAX.to_le_bytes());
        let err = PeImage::from_bytes(bytes).err().unwrap();
        assert!(err.contains("image base overflows"), "{err}");
    }

    #[test]
    fn accepts_uninitialized_sections_without_mapping_zero_padding() {
        let mut bytes = normal_pe();
        put_u32(&mut bytes, SECTION_TABLE + 40 + 16, 0);
        put_u32(&mut bytes, SECTION_TABLE + 40 + 20, 0);
        bytes.truncate(0x400);
        let pe = PeImage::from_bytes(bytes).unwrap();
        assert!(pe.sections[1].contains(0x2000, 0x200));
        assert_eq!(pe.rva_to_offset(0x2000), None);
        assert_eq!(pe.bytes_at_rva(0x2000, 1), None);
    }

    #[test]
    fn raw_bytes_remain_readable_when_virtual_size_is_smaller() {
        let mut bytes = normal_pe();
        put_u32(&mut bytes, SECTION_TABLE + 8, 0);
        let pe = PeImage::from_bytes(bytes).unwrap();
        assert_eq!(pe.bytes_at_rva(0x11FC, 4), Some(&b"AAAA"[..]));
    }

    #[test]
    fn pointer_scan_never_crosses_a_raw_section() {
        let mut pe = PeImage::from_bytes(normal_pe()).unwrap();
        let mut seen = Vec::new();
        assert_eq!(
            pe.scan_pointers(|rva, _| {
                seen.push(rva);
                false
            }),
            None
        );
        assert_eq!(seen.len(), 128);
        assert_eq!(seen[63], 0x11F8);
        assert_eq!(seen[64], 0x2000);
        assert_eq!(seen[127], 0x21F8);
        pe.sections[0].characteristics |= 0x2000_0000;
        assert_eq!(pe.scan_pointers(|_, _| true).map(|p| p.0), Some(0x2000));
    }

    #[test]
    fn mutated_public_section_fields_cannot_overflow_reads() {
        let mut pe = PeImage::from_bytes(normal_pe()).unwrap();
        pe.sections[0].virtual_address = u32::MAX - 3;
        assert!(!pe.sections[0].contains(u32::MAX - 3, 8));
        assert_eq!(pe.bytes_at_rva(u32::MAX - 3, 8), None);
        assert_eq!(pe.scan_pointers(|_, _| true).map(|p| p.0), Some(0x2000));
        pe.sections[1].raw_pointer = u32::MAX;
        assert_eq!(pe.rva_to_offset(0x2000), None);
    }
}
