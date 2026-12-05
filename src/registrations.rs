//! Discovery of `Il2CppCodeRegistration` and `Il2CppMetadataRegistration` in
//! the PE image, plus the structures they point to.
//!
//! `g_CodeRegistration` / `g_MetadataRegistration` are globals holding a
//! pointer to each struct, so discovery scans readable data for pointer-sized
//! values and validates each candidate struct by its own signature:
//! - modern v31 code registration: at offset 15 pointers sits
//!   `codeGenModulesCount`. Counts, pointer tables, code addresses and a
//!   bijection with metadata image names validate the candidate layout.
//! - metadata registration: at offset 6 pointers sits `typesCount`, which must
//!   cover the metadata type-def count, and every `types[]` entry must decode
//!   to a plausible `Il2CppType`.

use crate::metadata::Metadata;
use crate::pe::PeImage;
use crate::types::Il2CppType;

const MAX_TABLE_COUNT: usize = 2_000_000;

fn read_pointer_array(pe: &PeImage, va: u64, count: usize) -> Option<Vec<u64>> {
    if count > MAX_TABLE_COUNT {
        return None;
    }
    if count == 0 {
        return Some(Vec::new());
    }
    let raw = pe.bytes_at_rva(pe.va_to_rva(va)?, count.checked_mul(8)?)?;
    Some(
        raw.chunks_exact(8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
            .collect(),
    )
}

fn modern_code_registration_base(pe: &PeImage, count_va: u64) -> Option<u64> {
    // v31's modern native layout has two extra unresolved-call pointer tables;
    // do not infer a base from the module-table signature alone.
    let validate = |base: u64, modern: bool| -> Option<()> {
        let raw = pe.bytes_at_rva(pe.va_to_rva(base)?, if modern { 17 * 8 } else { 15 * 8 })?;
        let word = |i: usize| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
        let table = |count: u64, ptr: u64| -> Option<Vec<u64>> {
            if ptr != 0 {
                pe.bytes_at_rva(pe.va_to_rva(ptr)?, 1)?;
            }
            read_pointer_array(pe, ptr, usize::try_from(count).ok()?)
        };
        let code_table = |count: u64, ptr: u64| -> Option<()> {
            let pointers = table(count, ptr)?;
            pointers
                .iter()
                .all(|&va| {
                    va == 0
                        || pe.va_to_rva(va).is_some_and(|rva| {
                            pe.sections
                                .iter()
                                .any(|s| s.is_executable() && s.contains(rva, 1))
                                && pe.bytes_at_rva(rva, 1).is_some()
                        })
                })
                .then_some(())
        };
        for (count, ptr) in [(0, 1), (2, 3), (5, 6), (7, 8)] {
            code_table(word(count), word(ptr))?;
        }
        if word(4) != 0 {
            // Adjustor thunks have their own index domain, not the generic
            // method count. The registration does not carry their length.
            pe.bytes_at_rva(pe.va_to_rva(word(4))?, 8)?;
        }
        if modern {
            for ptr in [9, 10] {
                if word(ptr) != 0 {
                    code_table(word(7), word(ptr))?;
                }
            }
        }
        let interop = if modern { 11 } else { 9 };
        for count in [interop, interop + 2] {
            table(word(count), word(count + 1))?;
        }
        Some(())
    };
    let base = count_va.checked_sub(15 * 8)?;
    validate(base, true)?;
    // A mostly empty older header can also look like the modern layout at a
    // shifted base. Recognize it only to reject ambiguity, not to support it.
    if count_va
        .checked_sub(13 * 8)
        .and_then(|old| validate(old, false))
        .is_some()
    {
        return None;
    }
    Some(base)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Il2CppGenericContext {
    pub class_inst: u64,
    pub method_inst: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Il2CppGenericClass {
    /// v27+: pointer to the generic type definition `Il2CppType`.
    pub type_ptr: u64,
    pub context: Il2CppGenericContext,
    pub cached_class: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Il2CppGenericInst {
    pub type_argc: i32,
    pub type_argv: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Il2CppArrayType {
    pub etype: u64,
    pub rank: u8,
    pub num_sizes: u8,
    pub num_lo_bounds: u8,
    pub sizes: u64,
    pub lo_bounds: u64,
}

pub struct Registrations {
    pub pe: PeImage,
    pub code_registration_va: u64,
    pub metadata_registration_va: u64,
    pub generic_method_pointers: Vec<u64>,
    pub method_pointers: Vec<u64>,
    pub types: Vec<Il2CppType>,
    pub types_va: Vec<u64>,
    pub field_offsets: Vec<u64>,
    pub type_definition_sizes: Vec<u32>,
    /// Legacy public name: these are `genericClasses` (MR slots 0/1), not
    /// `genericInsts` (slots 2/3). Kept to preserve source compatibility.
    pub generic_insts: Vec<(u64, Il2CppGenericClass)>,
    pub module_method_counts: Vec<usize>,
}

impl Registrations {
    pub fn read_u64(&self, va: u64) -> Option<u64> {
        self.pe.u64_at_va(va)
    }

    pub fn read_u32(&self, va: u64) -> Option<u32> {
        self.pe.u32_at_va(va)
    }

    pub fn type_index_of_va(&self, va: u64) -> Option<usize> {
        self.types_va.iter().position(|&t| t == va)
    }

    pub fn read_type_va(&self, va: u64) -> Option<Il2CppType> {
        self.type_index_of_va(va)
            .and_then(|i| self.types.get(i).copied())
    }

    /// Read a plain-old-data struct from the image by virtual address.
    pub fn read_struct<T: Pod>(&self, va: u64) -> Option<T> {
        let rva = self.pe.va_to_rva(va)?;
        let bytes = self.pe.bytes_at_rva(rva, T::SIZE)?;
        Some(T::from_bytes(bytes))
    }

    pub fn method_pointer_for_token(&self, image_index: usize, token: u32) -> Option<u64> {
        if token >> 24 != 0x06 {
            return None;
        }
        let index = (token & 0x00FF_FFFF) as usize;
        let count = *self.module_method_counts.get(image_index)?;
        if index == 0 || index > count {
            return None;
        }
        // Module method pointer arrays are concatenated in image order.
        let base = self.module_method_counts[..image_index]
            .iter()
            .try_fold(0usize, |base, &count| base.checked_add(count))?;
        self.method_pointers
            .get(base.checked_add(index - 1)?)
            .copied()
    }

    pub fn discover(pe: &PeImage, meta: &Metadata) -> Result<Registrations, String> {
        let (code_registration_va, module_pointers) = Self::find_code_registration(pe, meta)?;
        let (metadata_registration_va, types_va, types) =
            Self::find_metadata_registration(pe, meta)?;

        // Decode the code registration record.
        let read_cr = |i: usize| {
            pe.u64_at_va(code_registration_va + (i * 8) as u64)
                .unwrap_or(0)
        };
        let generic_count = read_cr(2) as usize;
        let generic_ptr = read_cr(3);

        let mut method_pointers = Vec::new();
        let mut module_method_counts = Vec::with_capacity(meta.image_defs.len());
        let mut modules_in_name_order: Vec<u64> = vec![0; meta.image_defs.len()];
        for &module_ptr in &module_pointers {
            let Some(rva) = pe.va_to_rva(module_ptr) else {
                continue;
            };
            let Some(name_ptr) = pe.u64_at_rva(rva) else {
                continue;
            };
            let Some(name) = pe.read_cstring_at_va(name_ptr) else {
                continue;
            };
            if let Some(idx) = (0..meta.image_defs.len()).find(|&k| meta.image_name(k) == name) {
                modules_in_name_order[idx] = module_ptr;
            }
        }
        for (i, &module_ptr) in modules_in_name_order.iter().enumerate() {
            let rva = pe
                .va_to_rva(module_ptr)
                .ok_or("code gen module pointer outside image")?;
            // Il2CppCodeGenModule (v31): moduleName, methodPointerCount,
            // methodPointers, adjustorThunkCount, adjustorThunks, ...
            let raw = pe
                .bytes_at_rva(rva, 17 * 8)
                .ok_or("code gen module truncated")?;
            let u = |n: usize| u64::from_le_bytes(raw[n * 8..n * 8 + 8].try_into().unwrap());
            let method_pointer_count = u(1);
            let method_pointers_ptr = u(2);
            let n = usize::try_from(method_pointer_count)
                .map_err(|_| "module method count overflow")?;
            if n > MAX_TABLE_COUNT {
                return Err(format!("implausible method count {n} for module {i}"));
            }
            let pointers = read_pointer_array(pe, method_pointers_ptr, n)
                .ok_or_else(|| format!("method pointer array truncated for module {i}"))?;
            module_method_counts.push(n);
            method_pointers.extend(pointers);
        }

        let mread = |i: usize| {
            pe.u64_at_va(metadata_registration_va + (i * 8) as u64)
                .unwrap_or(0)
        };
        let generic_classes_count = mread(0) as usize;
        let generic_classes_ptr = mread(1);
        let field_offsets_count = mread(10) as usize;
        let field_offsets_ptr = mread(11);
        let type_def_sizes_count = mread(12) as usize;
        let type_def_sizes_ptr = mread(13);

        let field_offsets = read_pointer_array(pe, field_offsets_ptr, field_offsets_count)
            .ok_or("field offsets pointer array truncated")?;
        let sizes = read_pointer_array(pe, type_def_sizes_ptr, type_def_sizes_count)
            .ok_or("type definition sizes pointer array truncated")?;
        let mut type_definition_sizes = Vec::with_capacity(sizes.len());
        for ptr in sizes {
            type_definition_sizes.push(
                pe.u32_at_va(ptr)
                    .ok_or("type definition size record truncated")?,
            );
        }

        let mut generic_insts = Vec::new();
        let classes = read_pointer_array(pe, generic_classes_ptr, generic_classes_count)
            .ok_or("generic classes pointer array truncated")?;
        for ptr in classes {
            let gc = pe
                .va_to_rva(ptr)
                .and_then(|rva| pe.bytes_at_rva(rva, 32))
                .map(<Il2CppGenericClass as Pod>::from_bytes)
                .ok_or("generic class record truncated")?;
            generic_insts.push((ptr, gc));
        }

        Ok(Registrations {
            pe: pe.clone_image(),
            code_registration_va,
            metadata_registration_va,
            generic_method_pointers: read_pointer_array(pe, generic_ptr, generic_count)
                .ok_or("generic method pointer array truncated")?,
            method_pointers,
            types,
            types_va,
            field_offsets,
            type_definition_sizes,
            generic_insts,
            module_method_counts,
        })
    }

    fn find_code_registration(pe: &PeImage, meta: &Metadata) -> Result<(u64, Vec<u64>), String> {
        // Signature: an aligned word equal to the image count, followed by a
        // pointer to a module table containing each metadata image exactly
        // once. Validate the complete modern layout before returning its base.
        let image_count = meta.image_defs.len() as u64;
        if image_count == 0 || image_count > 5000 {
            return Err("unsupported code gen module count".into());
        }
        let mut found: Option<(u64, Vec<u64>)> = None;
        pe.scan_pointers(|rva, value| {
            if found.is_some() {
                return true;
            }
            if rva < 8 || pe.u64_at_rva(rva - 8) != Some(image_count) {
                return false;
            }
            if pe.va_to_rva(value).is_none() {
                return false;
            }
            let Some(modules) = read_pointer_array(pe, value, image_count as usize) else {
                return false;
            };
            let mut matched = vec![false; meta.image_defs.len()];
            for &module_ptr in &modules {
                let Some(mrva) = pe.va_to_rva(module_ptr) else {
                    return false;
                };
                let Some(name_ptr) = pe.u64_at_rva(mrva) else {
                    return false;
                };
                let Some(name) = pe.read_cstring_at_va(name_ptr) else {
                    return false;
                };
                let Some(index) =
                    (0..matched.len()).find(|&k| !matched[k] && meta.image_name(k) == name)
                else {
                    return false;
                };
                matched[index] = true;
            }
            let count_va = pe.rva_to_va(rva - 8);
            let Some(start_va) = modern_code_registration_base(pe, count_va) else {
                return false;
            };
            found = Some((start_va, modules));
            true
        });
        found.ok_or_else(|| {
            "could not locate a validated modern v31 Il2CppCodeRegistration".to_string()
        })
    }

    fn find_metadata_registration(
        pe: &PeImage,
        meta: &Metadata,
    ) -> Result<(u64, Vec<u64>, Vec<Il2CppType>), String> {
        // Signature: two aligned words 16 bytes apart equal to the type-def
        // count (fieldOffsetsCount at field 10, typeDefinitionsSizesCount at
        // field 12), with readable sizes and types tables after them. The
        // registration starts 10 pointers before the first count.
        let type_count = meta.type_defs.len() as u64;
        let mut found: Option<(u64, Vec<u64>, Vec<Il2CppType>)> = None;
        pe.scan_pointers(|rva, _value| {
            if found.is_some() {
                return true;
            }
            if pe.u64_at_rva(rva) != Some(type_count) || pe.u64_at_rva(rva + 16) != Some(type_count)
            {
                return false;
            }

            let Some(sizes_ptr) = pe.u64_at_rva(rva + 24) else {
                return false;
            };
            if pe.va_to_rva(sizes_ptr).is_none() {
                return false;
            }
            let Some(start_va) = pe.rva_to_va(rva).checked_sub(10 * 8) else {
                return false;
            };
            if pe
                .va_to_rva(start_va)
                .and_then(|rva| pe.bytes_at_rva(rva, 16 * 8))
                .is_none()
            {
                return false;
            }
            let Some(types_count) = pe.u64_at_va(start_va + 6 * 8) else {
                return false;
            };
            let types_count = types_count as usize;
            if types_count < meta.type_defs.len() || types_count > 2_000_000 {
                return false;
            }
            let Some(types_ptr) = pe.u64_at_va(start_va + 7 * 8) else {
                return false;
            };
            if pe.va_to_rva(types_ptr).is_none() {
                return false;
            }
            let mut types_va = Vec::with_capacity(types_count);
            let mut types = Vec::with_capacity(types_count);
            for i in 0..types_count {
                let Some(ptr) = pe.u64_at_va(types_ptr + (i as u64) * 8) else {
                    return false;
                };
                let Some(trva) = pe.va_to_rva(ptr) else {
                    return false;
                };
                let Some(raw) = pe.bytes_at_rva(trva, 16) else {
                    return false;
                };
                let data = u64::from_le_bytes(raw[..8].try_into().unwrap());
                let bits = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                let t = Il2CppType::from_raw(data, bits);
                let kind_ok = (0x01..=0x21).contains(&t.kind)
                    || matches!(t.kind, 0x40 | 0x41 | 0x45 | 0x55 | 0xff);
                let data_ok = match t.kind {
                    0x11 | 0x12 => (t.data as usize) < meta.type_defs.len(),
                    0x0f | 0x10 | 0x14 | 0x1d => pe.va_to_rva(t.data).is_some(),
                    _ => true,
                };
                if !kind_ok || !data_ok {
                    return false;
                }
                types_va.push(ptr);
                types.push(t);
            }

            found = Some((start_va, types_va, types));
            true
        });
        found.ok_or_else(|| "could not locate Il2CppMetadataRegistration".to_string())
    }
}
/// Counts encoded in `Il2CppMetadataRegistration`, discoverable without
/// metadata. Used to check that a GameAssembly.dll pairs with a
/// global-metadata.dat before dumping.
#[derive(Debug, Clone, Copy)]
pub struct MetadataCounts {
    pub metadata_registration_va: u64,
    pub type_definitions: u64,
    pub types: u64,
    pub generic_insts: u64,
}

/// Lenient scan for `Il2CppMetadataRegistration` using the twin-count
/// signature (fieldOffsetsCount at field 10 and typeDefinitionsSizesCount at
/// field 12 are equal to the type-definition count). No metadata required.
pub fn probe_metadata_counts(pe: &PeImage) -> Option<MetadataCounts> {
    let mut found: Option<MetadataCounts> = None;
    pe.scan_pointers(|rva, _value| {
        if found.is_some() {
            return true;
        }
        let Some(count) = pe.u64_at_rva(rva) else {
            return false;
        };
        if count <= 1_000 || count >= 5_000_000 || pe.u64_at_rva(rva + 16) != Some(count) {
            return false;
        }
        let Some(sizes) = pe.u64_at_rva(rva + 24) else {
            return false;
        };
        if pe.va_to_rva(sizes).is_none() {
            return false;
        }
        let Some(mr) = pe.rva_to_va(rva).checked_sub(10 * 8) else {
            return false;
        };
        let Some(types) = pe.u64_at_va(mr + 6 * 8) else {
            return false;
        };
        let Some(generic_insts) = pe.u64_at_va(mr + 2 * 8) else {
            return false;
        };
        if types < count || types > 5_000_000 {
            return false;
        }
        found = Some(MetadataCounts {
            metadata_registration_va: mr,
            type_definitions: count,
            types,
            generic_insts,
        });
        true
    });
    found
}

/// Scan for the validated modern v31 native code-registration layout and a
/// module table with distinct `*.dll` names. Returns (va, count, total_methods).
pub fn probe_code_registration(pe: &PeImage) -> Option<(u64, usize, usize)> {
    let mut found: Option<(u64, usize, usize)> = None;
    pe.scan_pointers(|rva, value| {
        if found.is_some() {
            return true;
        }
        if rva < 8 || pe.va_to_rva(value).is_none() {
            return false;
        }
        let Some(count_word) = pe.u64_at_rva(rva - 8) else {
            return false;
        };
        let count = count_word as usize;
        if !(1..=5000).contains(&count) {
            return false;
        }
        let Some(start) = modern_code_registration_base(pe, pe.rva_to_va(rva - 8)) else {
            return false;
        };
        let Some(module_pointers) = read_pointer_array(pe, value, count) else {
            return false;
        };
        let mut modules = 0usize;
        let mut total = 0usize;
        let mut names = std::collections::HashSet::new();
        for module_ptr in module_pointers {
            let Some(mrva) = pe.va_to_rva(module_ptr) else {
                return false;
            };
            let Some(name_ptr) = pe.u64_at_rva(mrva) else {
                return false;
            };
            match pe.read_cstring_at_va(name_ptr) {
                Some(name)
                    if !name.is_empty()
                        && name.ends_with(".dll")
                        && name.len() < 128
                        && name.chars().all(|c| c.is_ascii_graphic())
                        && names.insert(name) => {}
                _ => return false,
            }
            let Some(method_count) = module_ptr.checked_add(8).and_then(|va| pe.u64_at_va(va))
            else {
                return false;
            };
            let Some(method_ptr) = module_ptr.checked_add(16).and_then(|va| pe.u64_at_va(va))
            else {
                return false;
            };
            if read_pointer_array(pe, method_ptr, method_count as usize).is_none() {
                return false;
            }
            modules += 1;
            let Some(sum) = total.checked_add(method_count as usize) else {
                return false;
            };
            total = sum;
        }
        found = Some((start, modules, total));
        true
    });
    found
}

pub trait Pod: Sized {
    const SIZE: usize;
    fn from_bytes(bytes: &[u8]) -> Self;
}

impl Pod for Il2CppGenericInst {
    const SIZE: usize = 16;
    fn from_bytes(b: &[u8]) -> Self {
        Il2CppGenericInst {
            type_argc: i32::from_le_bytes(b[..4].try_into().unwrap()),
            type_argv: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        }
    }
}

impl Pod for Il2CppArrayType {
    const SIZE: usize = 32;
    fn from_bytes(b: &[u8]) -> Self {
        Il2CppArrayType {
            etype: u64::from_le_bytes(b[..8].try_into().unwrap()),
            rank: b[8],
            num_sizes: b[9],
            num_lo_bounds: b[10],
            sizes: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            lo_bounds: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        }
    }
}

impl Pod for Il2CppGenericClass {
    const SIZE: usize = 32;
    fn from_bytes(b: &[u8]) -> Self {
        Il2CppGenericClass {
            type_ptr: u64::from_le_bytes(b[..8].try_into().unwrap()),
            context: Il2CppGenericContext {
                class_inst: u64::from_le_bytes(b[8..16].try_into().unwrap()),
                method_inst: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            },
            cached_class: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        }
    }
}

impl PeImage {
    /// Cheap handle clone for storing inside `Registrations`.
    pub fn clone_image(&self) -> PeImage {
        PeImage {
            bytes: self.bytes.clone(),
            image_base: self.image_base,
            sections: self
                .sections
                .iter()
                .map(|s| crate::pe::Section {
                    name: s.name.clone(),
                    virtual_address: s.virtual_address,
                    virtual_size: s.virtual_size,
                    raw_pointer: s.raw_pointer,
                    raw_size: s.raw_size,
                    characteristics: s.characteristics,
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::{ImageDef, Section, MAGIC};
    use crate::pe::Section as PeSection;

    const BASE: u64 = 0x100000;
    const CR: u64 = BASE + 0x1100;
    const MR: u64 = BASE + 0x1800;

    fn put(pe: &mut PeImage, va: u64, value: u64) {
        let at = pe.rva_to_offset(pe.va_to_rva(va).unwrap()).unwrap();
        pe.bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn fixture() -> (PeImage, Metadata) {
        let mut bytes = vec![0; 256 + 88];
        bytes[..4].copy_from_slice(&MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&31i32.to_le_bytes());
        bytes[8 + 19 * 8..12 + 19 * 8].copy_from_slice(&256u32.to_le_bytes());
        bytes[12 + 19 * 8..16 + 19 * 8].copy_from_slice(&88u32.to_le_bytes());
        bytes[256 + 12..256 + 16].copy_from_slice(&(-1i32).to_le_bytes());
        let mut meta = Metadata::from_bytes(bytes).unwrap();
        meta.header.string = Section {
            offset: meta.bytes.len() as u32,
            size: 13,
        };
        meta.bytes.extend_from_slice(b"\0A.dll\0B.dll\0");
        for name_index in [1, 7] {
            meta.image_defs.push(ImageDef {
                name_index,
                assembly_index: 0,
                type_start: 0,
                type_count: 0,
                exported_type_start: -1,
                exported_type_count: 0,
                entry_point_index: -1,
                token: 0,
                custom_attribute_start: 0,
                custom_attribute_count: 0,
            });
        }
        let mut pe = PeImage {
            bytes: vec![0; 0x4100],
            image_base: BASE,
            sections: vec![
                PeSection {
                    name: ".rdata".into(),
                    virtual_address: 0x1000,
                    virtual_size: 0x4000,
                    raw_pointer: 0,
                    raw_size: 0x4000,
                    characteristics: 0x40000000,
                },
                PeSection {
                    name: ".text".into(),
                    virtual_address: 0x8000,
                    virtual_size: 0x100,
                    raw_pointer: 0x4000,
                    raw_size: 0x100,
                    characteristics: 0x60000000,
                },
            ],
        };
        for (slot, value) in [
            (0, 1),
            (1, BASE + 0x2300),
            (2, 1),
            (3, BASE + 0x2310),
            (5, 1),
            (6, BASE + 0x2320),
            (15, 2),
            (16, BASE + 0x1300),
        ] {
            put(&mut pe, CR + slot * 8, value);
        }
        // Reverse-P/Invoke, generic methods and invokers deliberately differ.
        for (rva, value) in [
            (0x2300, BASE + 0x8000),
            (0x2310, BASE + 0x8010),
            (0x2320, BASE + 0x8020),
            (0x2400, BASE + 0x8040),
            (0x2410, BASE + 0x8050),
            (0x2418, BASE + 0x8060),
        ] {
            put(&mut pe, BASE + rva, value);
        }
        // Native module order is the reverse of metadata image order.
        for (rva, value) in [
            (0x1300, BASE + 0x1500),
            (0x1308, BASE + 0x1400),
            (0x1400, BASE + 0x1600),
            (0x1408, 1),
            (0x1410, BASE + 0x2400),
            (0x1500, BASE + 0x1610),
            (0x1508, 2),
            (0x1510, BASE + 0x2410),
        ] {
            put(&mut pe, BASE + rva, value);
        }
        for (rva, name) in [(0x1600, b"A.dll\0"), (0x1610, b"B.dll\0")] {
            let at = pe.rva_to_offset(rva).unwrap();
            pe.bytes[at..at + name.len()].copy_from_slice(name);
        }
        for (slot, value) in [
            (0, 1),
            (1, BASE + 0x2800),
            (2, 2),
            (3, BASE + 0x2810),
            (6, 1),
            (7, BASE + 0x2600),
            (10, 1),
            (11, BASE + 0x2820),
            (12, 1),
            (13, BASE + 0x2830),
        ] {
            put(&mut pe, MR + slot * 8, value);
        }
        for (rva, value) in [
            (0x2600, BASE + 0x2700),
            (0x2700, 0),
            (0x2708, 0x12 << 16),
            (0x2800, BASE + 0x2900),
            (0x2810, BASE + 0x2a00),
            (0x2818, BASE + 0x2a10),
            (0x2820, BASE + 0x2b00),
            (0x2830, BASE + 0x2c00),
            (0x2900, BASE + 0x2700),
            (0x2908, BASE + 0x2a00),
            (0x2a00, 1),
            (0x2a08, BASE + 0x2a80),
            (0x2a80, BASE + 0x2700),
            (0x2c00, 0x30),
        ] {
            put(&mut pe, BASE + rva, value);
        }
        (pe, meta)
    }

    #[test]
    fn method_tokens_are_method_defs_with_module_local_rids() {
        let (pe, meta) = fixture();
        let mut regs = Registrations::discover(&pe, &meta).unwrap();
        assert_eq!(regs.module_method_counts, [1, 2]);
        assert_eq!(
            regs.method_pointer_for_token(0, 0x06000001),
            Some(BASE + 0x8040)
        );
        assert_eq!(
            regs.method_pointer_for_token(1, 0x06000001),
            Some(BASE + 0x8050)
        );
        assert_eq!(
            regs.method_pointer_for_token(1, 0x06000002),
            Some(BASE + 0x8060)
        );
        for token in [
            0x06000000, 0x06000002, 0x06ffffff, 0x04000001, 0x02000001, 1,
        ] {
            assert_eq!(regs.method_pointer_for_token(0, token), None, "{token:#x}");
        }
        assert_eq!(regs.method_pointer_for_token(2, 0x06000001), None);
        regs.method_pointers.truncate(1);
        assert_eq!(regs.method_pointer_for_token(1, 0x06000001), None);
    }

    #[test]
    fn discovery_uses_modern_base_generic_slots_and_indirected_sizes() {
        let (pe, meta) = fixture();
        let regs = Registrations::discover(&pe, &meta).unwrap();
        assert_eq!(regs.code_registration_va, CR);
        assert_eq!(regs.metadata_registration_va, MR);
        assert_eq!(regs.generic_method_pointers, [BASE + 0x8010]);
        assert_eq!(regs.type_definition_sizes, [0x30]);
        assert_eq!(regs.generic_insts.len(), 1); // MR0/1 classes, not the two MR2/3 insts.
        assert_eq!(regs.generic_insts[0].0, BASE + 0x2900);
        assert_eq!(regs.generic_insts[0].1.type_ptr, BASE + 0x2700);
        let inst = regs
            .read_struct::<Il2CppGenericInst>(BASE + 0x2a00)
            .unwrap();
        assert_eq!(inst.type_argc, 1);
        assert_eq!(inst.type_argv, BASE + 0x2a80);
        assert_eq!(probe_code_registration(&pe), Some((CR, 2, 3)));
    }

    #[test]
    fn adjustor_thunks_do_not_use_generic_method_pointer_count() {
        let (mut pe, meta) = fixture();
        put(&mut pe, CR + 2 * 8, 2);
        put(&mut pe, BASE + 0x2318, BASE + 0x8018);
        // Only one thunk fits in this section; generic methods have two.
        put(&mut pe, CR + 4 * 8, BASE + 0x4ff8);
        put(&mut pe, BASE + 0x4ff8, BASE + 0x8030);
        let regs = Registrations::discover(&pe, &meta).unwrap();
        assert_eq!(regs.code_registration_va, CR);
        assert_eq!(regs.generic_method_pointers, [BASE + 0x8010, BASE + 0x8018]);
        assert_eq!(probe_code_registration(&pe), Some((CR, 2, 3)));
    }

    #[test]
    fn discovery_rejects_truncated_module_pointer_arrays() {
        let (mut pe, meta) = fixture();
        put(&mut pe, BASE + 0x1510, BASE + 0x4ff8);
        put(&mut pe, BASE + 0x4ff8, BASE + 0x8050);
        let error = Registrations::discover(&pe, &meta).err().unwrap();
        assert!(
            error.contains("method pointer array truncated for module 1"),
            "{error}"
        );
        assert_eq!(probe_code_registration(&pe), None);
    }

    #[test]
    fn duplicate_module_names_do_not_replace_a_missing_metadata_image() {
        let (mut pe, meta) = fixture();
        put(&mut pe, BASE + 0x1500, BASE + 0x1600);
        assert!(Registrations::discover(&pe, &meta).is_err());
        assert_eq!(probe_code_registration(&pe), None);
    }

    #[test]
    fn modern_registration_requires_executable_function_pointers() {
        let (mut pe, meta) = fixture();
        put(&mut pe, BASE + 0x2310, BASE + 0x1000);
        assert!(Registrations::discover(&pe, &meta).is_err());
        assert_eq!(probe_code_registration(&pe), None);
    }

    #[test]
    fn unsupported_native_layout_is_not_shifted_into_a_guessed_base() {
        let (mut pe, meta) = fixture();
        for slot in 0..17 {
            put(&mut pe, CR + slot * 8, 0);
        }
        for (slot, value) in [
            (0, 1),
            (1, BASE + 0x2300),
            (2, 1),
            (3, BASE + 0x2310),
            (5, 1),
            (6, BASE + 0x2320),
            (13, 2),
            (14, BASE + 0x1300),
        ] {
            put(&mut pe, CR + slot * 8, value);
        }
        assert!(Registrations::discover(&pe, &meta).is_err());
        assert_eq!(probe_code_registration(&pe), None);
    }

    #[test]
    fn ambiguous_sparse_native_headers_are_rejected_instead_of_shifted() {
        let (mut pe, meta) = fixture();
        for slot in 0..15 {
            put(&mut pe, CR + slot * 8, 0);
        }
        assert!(Registrations::discover(&pe, &meta).is_err());
        assert_eq!(probe_code_registration(&pe), None);

        // An older slot-13 layout with no generic methods used to pass the
        // modern header checks at base - 16; the competing layout rejects it.
        put(&mut pe, CR + 15 * 8, 0);
        put(&mut pe, CR + 16 * 8, 0);
        for (slot, value) in [(5, 1), (6, BASE + 0x2320), (13, 2), (14, BASE + 0x1300)] {
            put(&mut pe, CR + slot * 8, value);
        }
        assert!(Registrations::discover(&pe, &meta).is_err());
        assert_eq!(probe_code_registration(&pe), None);
    }

    #[test]
    fn discovery_rejects_unreadable_sizes_and_overflowing_method_tables() {
        let (mut pe, meta) = fixture();
        put(&mut pe, BASE + 0x2830, BASE + 0x4fff);
        assert!(Registrations::discover(&pe, &meta)
            .err()
            .unwrap()
            .contains("size record truncated"));
        let (mut pe, meta) = fixture();
        put(&mut pe, BASE + 0x1510, u64::MAX - 7);
        assert!(Registrations::discover(&pe, &meta).is_err());
        assert_eq!(probe_code_registration(&pe), None);
    }
}
