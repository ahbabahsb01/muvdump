//! Discovery of `Il2CppCodeRegistration` and `Il2CppMetadataRegistration` in
//! the PE image, plus the structures they point to.
//!
//! `g_CodeRegistration` / `g_MetadataRegistration` are globals holding a
//! pointer to each struct, so discovery scans readable data for pointer-sized
//! values and validates each candidate struct by its own signature:
//! - code registration: at offset 13 pointers sits `codeGenModulesCount`,
//!   which must equal the metadata image count; every module name must match
//!   the metadata image name at the same index.
//! - metadata registration: at offset 6 pointers sits `typesCount`, which must
//!   cover the metadata type-def count, and every `types[]` entry must decode
//!   to a plausible `Il2CppType`.

use crate::metadata::Metadata;
use crate::pe::PeImage;
use crate::types::Il2CppType;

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
        self.type_index_of_va(va).and_then(|i| self.types.get(i).copied())
    }

    /// Read a plain-old-data struct from the image by virtual address.
    pub fn read_struct<T: Pod>(&self, va: u64) -> Option<T> {
        let rva = self.pe.va_to_rva(va)?;
        let bytes = self.pe.bytes_at_rva(rva, T::SIZE)?;
        Some(T::from_bytes(bytes))
    }

    pub fn method_pointer_for_token(&self, image_index: usize, token: u32) -> Option<u64> {
        let index = (token & 0x00FF_FFFF) as usize;
        if index == 0 {
            return None;
        }
        // Module method pointer arrays are concatenated in image order.
        let mut base = 0usize;
        for (i, count) in self.module_method_counts.iter().enumerate() {
            if i == image_index {
                return self.method_pointers.get(base + index - 1).copied();
            }
            base += count;
        }
        None
    }

    pub fn discover(pe: &PeImage, meta: &Metadata) -> Result<Registrations, String> {
        let (code_registration_va, module_pointers) = Self::find_code_registration(pe, meta)?;
        let (metadata_registration_va, types_va, types) =
            Self::find_metadata_registration(pe, meta)?;

        // Decode the code registration record.
        let read_cr = |i: usize| pe.u64_at_va(code_registration_va + (i * 8) as u64).unwrap_or(0);
        let generic_count = read_cr(0) as usize;
        let generic_ptr = read_cr(1);

        let mut method_pointers = Vec::new();
        let mut module_method_counts = Vec::with_capacity(meta.image_defs.len());
        let mut modules_in_name_order: Vec<u64> = vec![0; meta.image_defs.len()];
        for &module_ptr in &module_pointers {
            let Some(rva) = pe.va_to_rva(module_ptr) else { continue };
            let Some(name_ptr) = pe.u64_at_rva(rva) else { continue };
            let Some(name) = pe.read_cstring_at_va(name_ptr) else { continue };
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
            let method_pointer_count = u(1) as i64;
            let method_pointers_ptr = u(2);
            let n = method_pointer_count.max(0) as usize;
            if n > 2_000_000 {
                return Err(format!("implausible method count {n} for module {i}"));
            }
            module_method_counts.push(n);
            for j in 0..n {
                match pe.u64_at_va(method_pointers_ptr + (j * 8) as u64) {
                    Some(p) => method_pointers.push(p),
                    None => break,
                }
            }
        }

        let mread = |i: usize| pe.u64_at_va(metadata_registration_va + (i * 8) as u64).unwrap_or(0);
        let generic_insts_count = mread(2) as i64;
        let generic_insts_ptr = mread(3);
        let field_offsets_count = mread(10) as i64;
        let field_offsets_ptr = mread(11);
        let type_def_sizes_count = mread(12) as i64;
        let type_def_sizes_ptr = mread(13);

        let mut field_offsets = Vec::with_capacity(field_offsets_count.max(0) as usize);
        for i in 0..field_offsets_count.max(0) as usize {
            match pe.u64_at_va(field_offsets_ptr + (i * 8) as u64) {
                Some(p) => field_offsets.push(p),
                None => break,
            }
        }
        let mut type_definition_sizes = Vec::with_capacity(type_def_sizes_count.max(0) as usize);
        for i in 0..type_def_sizes_count.max(0) as usize {
            type_definition_sizes
                .push(pe.u32_at_va(type_def_sizes_ptr + (i * 4) as u64).unwrap_or(0));
        }

        let mut generic_insts = Vec::new();
        for i in 0..generic_insts_count.max(0) as usize {
            let Some(ptr) = pe.u64_at_va(generic_insts_ptr + (i * 8) as u64) else {
                break;
            };
            let gc = pe
                .va_to_rva(ptr)
                .and_then(|rva| pe.bytes_at_rva(rva, 32))
                .map(<Il2CppGenericClass as Pod>::from_bytes)
                .unwrap_or_default();
            generic_insts.push((ptr, gc));
        }

        Ok(Registrations {
            pe: pe.clone_image(),
            code_registration_va,
            metadata_registration_va,
            generic_method_pointers: (0..generic_count)
                .filter_map(|i| pe.u64_at_va(generic_ptr + (i * 8) as u64))
                .collect(),
            method_pointers,
            types,
            types_va,
            field_offsets,
            type_definition_sizes,
            generic_insts,
            module_method_counts,
        })
    }

    fn find_code_registration(
        pe: &PeImage,
        meta: &Metadata,
    ) -> Result<(u64, Vec<u64>), String> {
        // Signature: an aligned word equal to the image count, followed by a
        // pointer to a module table whose i-th entry's name is the i-th
        // metadata image name. That word is `codeGenModulesCount` (field 13)
        // and the pointer is `codeGenModules` (field 14), so the registration
        // starts 14 pointers before the pointer.
        const MODULE_COUNT_FIELD: usize = 13;
        const MODULE_TABLE_FIELD: usize = 14;
        let image_count = meta.image_defs.len() as u64;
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
            let mut modules = Vec::with_capacity(image_count as usize);
            for i in 0..image_count {
                let Some(module_ptr) = pe.u64_at_va(value + i * 8) else {
                    return false;
                };
                let _ = i;
                let Some(mrva) = pe.va_to_rva(module_ptr) else {
                    return false;
                };
                let Some(name_ptr) = pe.u64_at_rva(mrva) else {
                    return false;
                };
                match pe.read_cstring_at_va(name_ptr) {
                    Some(name) if (0..meta.image_defs.len()).any(|k| meta.image_name(k) == name) => {}
                    _ => return false,
                }
                modules.push(module_ptr);
            }
            let count_va = pe.rva_to_va(rva - 8);
            let start_va = count_va - (MODULE_COUNT_FIELD as u64) * 8;
            let _ = MODULE_TABLE_FIELD;
            found = Some((start_va, modules));
            true
        });
        found.ok_or_else(|| "could not locate Il2CppCodeRegistration".to_string())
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
            let start_va = pe.rva_to_va(rva) - 10 * 8;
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

/// Lenient scan for `Il2CppCodeRegistration`: module table whose entries all
/// resolve to `*.dll` module names. Returns (va, module_count, total_methods).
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
        if !(50..=5000).contains(&count) {
            return false;
        }
        let mut modules = 0usize;
        let mut total = 0usize;
        for i in 0..count {
            let Some(module_ptr) = pe.u64_at_va(value + (i as u64) * 8) else {
                return false;
            };
            let Some(mrva) = pe.va_to_rva(module_ptr) else {
                return false;
            };
            let Some(name_ptr) = pe.u64_at_rva(mrva) else {
                return false;
            };
            match pe.read_cstring_at_va(name_ptr) {
                Some(name)
                    if !name.is_empty()
                        && name.len() < 128
                        && name.chars().all(|c| c.is_ascii_graphic()) => {}
                _ => return false,
            }
            let Some(method_count) = pe.u64_at_va(module_ptr + 8) else {
                return false;
            };
            if method_count > 2_000_000 {
                return false;
            }
            modules += 1;
            total += method_count as usize;
        }
        let start = pe.rva_to_va(rva) - 14 * 8;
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
