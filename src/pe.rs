//! Minimal PE (PE32+) image reader: sections, virtual address mapping and
//! little-endian primitive reads inside the mapped image.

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

    pub fn contains(&self, rva: u32, len: u32) -> bool {
        let span = self.virtual_size.max(self.raw_size);
        rva >= self.virtual_address && (rva - self.virtual_address).saturating_add(len) <= span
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
        let u16_at = |at: usize| -> Result<u16, String> {
            b.get(at..at + 2)
                .map(|s| u16::from_le_bytes([s[0], s[1]]))
                .ok_or_else(|| "PE truncated".to_string())
        };
        let u32_at = |at: usize| -> Result<u32, String> {
            b.get(at..at + 4)
                .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
                .ok_or_else(|| "PE truncated".to_string())
        };

        if u16_at(0)? != 0x5A4D {
            return Err("not a PE file (missing MZ)".into());
        }
        let pe_off = u32_at(0x3C)? as usize;
        if u32_at(pe_off)? != 0x0000_4550 {
            return Err("not a PE file (missing PE signature)".into());
        }
        let coff = pe_off + 4;
        let num_sections = u16_at(coff + 2)? as usize;
        let opt_size = u16_at(coff + 16)? as usize;
        let opt = coff + 20;
        let magic = u16_at(opt)?;
        if magic != 0x20B {
            return Err(format!("unsupported PE optional header magic {magic:#x} (PE32+ only)"));
        }
        let image_base = u32_at(opt + 24)? as u64 | ((u32_at(opt + 28)? as u64) << 32);
        let section_table = opt + opt_size;
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let at = section_table + i * 40;
            let name_bytes = b
                .get(at..at + 8)
                .ok_or_else(|| "PE section table truncated".to_string())?;
            let name = String::from_utf8_lossy(
                &name_bytes[..name_bytes.iter().position(|&c| c == 0).unwrap_or(8)],
            )
            .to_string();
            sections.push(Section {
                name,
                virtual_size: u32_at(at + 8)?,
                virtual_address: u32_at(at + 12)?,
                raw_size: u32_at(at + 16)?,
                raw_pointer: u32_at(at + 20)?,
                characteristics: u32_at(at + 36)?,
            });
        }
        self.image_base = image_base;
        self.sections = sections;
        Ok(self)
    }

    /// Map an RVA to a file offset.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let span = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva - s.virtual_address < span {
                let delta = rva - s.virtual_address;
                if delta >= s.raw_size {
                    return None;
                }
                return Some((s.raw_pointer + delta) as usize);
            }
        }
        None
    }

    /// Map an RVA to a virtual address (image base + RVA).
    pub fn rva_to_va(&self, rva: u32) -> u64 {
        self.image_base + rva as u64
    }

    /// Map a virtual address back to an RVA.
    pub fn va_to_rva(&self, va: u64) -> Option<u32> {
        va.checked_sub(self.image_base)
            .and_then(|r| u32::try_from(r).ok())
    }

    pub fn bytes_at_rva(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let off = self.rva_to_offset(rva)?;
        self.bytes.get(off..off + len)
    }

    pub fn u32_at_rva(&self, rva: u32) -> Option<u32> {
        self.bytes_at_rva(rva, 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn i32_at_rva(&self, rva: u32) -> Option<i32> {
        self.u32_at_rva(rva).map(|v| v as i32)
    }

    pub fn u64_at_rva(&self, rva: u32) -> Option<u64> {
        self.bytes_at_rva(rva, 8).map(|s| {
            u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
        })
    }

    pub fn u64_at_va(&self, va: u64) -> Option<u64> {
        self.u64_at_rva(self.va_to_rva(va)?)
    }

    pub fn u32_at_va(&self, va: u64) -> Option<u32> {
        self.u32_at_rva(self.va_to_rva(va)?)
    }

    pub fn read_cstring_at_rva(&self, rva: u32) -> Option<&str> {
        let off = self.rva_to_offset(rva)?;
        let rest = self.bytes.get(off..)?;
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
            let mut rva = s.virtual_address;
            let end = s.virtual_address + (span & !7);
            while rva + 8 <= end {
                if let Some(v) = self.u64_at_rva(rva) {
                    if visit(rva, v) {
                        return Some((rva, v));
                    }
                }
                rva += 8;
            }
        }
        None
    }
}
