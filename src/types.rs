//! IL2CPP type system: `Il2CppType` decoding and C#-style type name rendering.
//!
//! `Il2CppType` is a 16-byte record (data pointer + bitfield). The data union
//! means different things per kind:
//! - CLASS / VALUETYPE: type-definition index in metadata
//! - PTR / SZARRAY: VA of the element's `Il2CppType`
//! - VAR / MVAR: generic parameter index
//! - GENERICINST: VA of an `Il2CppGenericClass`
//! - ARRAY: VA of an `Il2CppArrayType`

use crate::metadata::Metadata;
use crate::registrations::{Il2CppArrayType, Il2CppGenericClass, Il2CppGenericInst, Registrations};

fn read_compressed_u32(bytes: &mut &[u8]) -> Option<u32> {
    let (&first, rest) = bytes.split_first()?;
    *bytes = rest;
    match first {
        0x00..=0x7f => Some(first as u32),
        0x80..=0xbf => {
            let (&next, rest) = bytes.split_first()?;
            *bytes = rest;
            Some(((first as u32 & 0x3f) << 8) | next as u32)
        }
        0xc0..=0xdf => {
            let tail = bytes.get(..3)?;
            let value = ((first as u32 & 0x1f) << 24)
                | ((tail[0] as u32) << 16)
                | ((tail[1] as u32) << 8)
                | tail[2] as u32;
            *bytes = &bytes[3..];
            Some(value)
        }
        0xf0 => {
            let value = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
            *bytes = &bytes[4..];
            Some(value)
        }
        0xfe => Some(u32::MAX - 1),
        0xff => Some(u32::MAX),
        _ => None,
    }
}

fn read_compressed_i32(bytes: &mut &[u8]) -> Option<i32> {
    let encoded = read_compressed_u32(bytes)?;
    Some(if encoded == u32::MAX {
        i32::MIN
    } else if encoded & 1 != 0 {
        -((encoded >> 1) as i32) - 1
    } else {
        (encoded >> 1) as i32
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeKind {
    Void = 0x01,
    Boolean = 0x02,
    Char = 0x03,
    I1 = 0x04,
    U1 = 0x05,
    I2 = 0x06,
    U2 = 0x07,
    I4 = 0x08,
    U4 = 0x09,
    I8 = 0x0a,
    U8 = 0x0b,
    R4 = 0x0c,
    R8 = 0x0d,
    String = 0x0e,
    Ptr = 0x0f,
    ByRef = 0x10,
    ValueType = 0x11,
    Class = 0x12,
    Var = 0x13,
    Array = 0x14,
    GenericInst = 0x15,
    TypedByRef = 0x16,
    I = 0x18,
    U = 0x19,
    FnPtr = 0x1b,
    Object = 0x1c,
    SzArray = 0x1d,
    MVar = 0x1e,
    CModReqd = 0x1f,
    CModOpt = 0x20,
    Internal = 0x21,
    Modifier = 0x40,
    Sentinel = 0x41,
    Pinned = 0x45,
    Enum = 0x55,
    TypeIndex = 0xff,
}

impl TypeKind {
    pub fn from_u8(v: u8) -> Option<TypeKind> {
        use TypeKind::*;
        Some(match v {
            0x01 => Void,
            0x02 => Boolean,
            0x03 => Char,
            0x04 => I1,
            0x05 => U1,
            0x06 => I2,
            0x07 => U2,
            0x08 => I4,
            0x09 => U4,
            0x0a => I8,
            0x0b => U8,
            0x0c => R4,
            0x0d => R8,
            0x0e => String,
            0x0f => Ptr,
            0x10 => ByRef,
            0x11 => ValueType,
            0x12 => Class,
            0x13 => Var,
            0x14 => Array,
            0x15 => GenericInst,
            0x16 => TypedByRef,
            0x18 => I,
            0x19 => U,
            0x1b => FnPtr,
            0x1c => Object,
            0x1d => SzArray,
            0x1e => MVar,
            0x1f => CModReqd,
            0x20 => CModOpt,
            0x21 => Internal,
            0x40 => Modifier,
            0x41 => Sentinel,
            0x45 => Pinned,
            0x55 => Enum,
            0xff => TypeIndex,
            _ => return None,
        })
    }

    /// Shorthand used in dump.cs, e.g. `long`, `int`, `float`.
    pub fn primitive_name(&self) -> Option<&'static str> {
        use TypeKind::*;
        Some(match self {
            Void => "void",
            Boolean => "bool",
            Char => "char",
            I1 => "sbyte",
            U1 => "byte",
            I2 => "short",
            U2 => "ushort",
            I4 => "int",
            U4 => "uint",
            I8 => "long",
            U8 => "ulong",
            R4 => "float",
            R8 => "double",
            String => "string",
            TypedByRef => "TypedReference",
            I => "IntPtr",
            U => "UIntPtr",
            Object => "object",
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Il2CppType {
    pub data: u64,
    pub attrs: u32,
    pub kind: u8,
    pub num_mods: u8,
    pub byref: bool,
    pub pinned: bool,
    pub valuetype: bool,
}

impl Il2CppType {
    pub fn from_raw(data: u64, bits: u32) -> Il2CppType {
        Il2CppType {
            data,
            attrs: bits & 0xffff,
            kind: ((bits >> 16) & 0xff) as u8,
            num_mods: ((bits >> 24) & 0x1f) as u8,
            byref: (bits >> 29) & 1 != 0,
            pinned: (bits >> 30) & 1 != 0,
            valuetype: (bits >> 31) & 1 != 0,
        }
    }
}

/// Everything needed to render type names and walk the class graph.
pub struct TypeRegistry<'a> {
    pub meta: &'a Metadata,
    pub regs: Option<&'a Registrations>,
    /// `types[]` decoded from metadata registration, indexed by type index.
    pub types: Vec<Option<Il2CppType>>,
}

impl<'a> TypeRegistry<'a> {
    pub fn build(meta: &'a Metadata, regs: Option<&'a Registrations>) -> TypeRegistry<'a> {
        let types = match regs {
            Some(r) => r.types.iter().map(|t| Some(*t)).collect(),
            None => Vec::new(),
        };
        TypeRegistry { meta, regs, types }
    }

    pub fn type_at(&self, index: i32) -> Option<Il2CppType> {
        if index < 0 {
            return None;
        }
        self.types.get(index as usize).copied().flatten()
    }

    /// Resolve a type payload that is a VA to another `Il2CppType`.    
    fn type_from_data(&self, data: u64) -> Option<Il2CppType> {
        self.regs?.read_type_va(data)
    }

    pub fn kind_of(&self, t: &Il2CppType) -> Option<TypeKind> {
        TypeKind::from_u8(t.kind)
    }

    /// Render a type index (as stored in metadata fields/methods) as C# text.
    pub fn name_of_index(&self, index: i32) -> String {
        match self.type_at(index) {
            Some(t) => self.render(&t, 0),
            None => "IL2CPP_TYPE_INDEX".to_string(),
        }
    }

    pub fn render(&self, t: &Il2CppType, depth: usize) -> String {
        if depth > 12 {
            return "?".into();
        }
        let Some(kind) = self.kind_of(t) else {
            return format!("0x{:02x}", t.kind);
        };
        use TypeKind::*;
        match kind {
            Ptr | ByRef => {
                let inner = self.type_from_data(t.data);
                match inner {
                    Some(inner_t) => {
                        let name = self.render(&inner_t, depth + 1);
                        if kind == ByRef {
                            format!("ref {name}")
                        } else if inner_t.kind == TypeKind::Void as u8 {
                            "void*".into()
                        } else {
                            format!("{name}*")
                        }
                    }
                    None => "void*".into(),
                }
            }
            SzArray => {
                let inner = self.type_from_data(t.data);
                let name = inner
                    .map(|it| self.render(&it, depth + 1))
                    .unwrap_or_else(|| "?".into());
                format!("{name}[]")
            }
            Array => {
                let Some(array) = self
                    .regs
                    .and_then(|r| r.read_struct::<Il2CppArrayType>(t.data))
                else {
                    return "?".into();
                };
                if array.rank == 0 {
                    return "?".into();
                }
                let name = self
                    .type_from_data(array.etype)
                    .map(|it| self.render(&it, depth + 1))
                    .unwrap_or_else(|| "?".into());
                if array.rank == 1 {
                    format!("{name}[*]")
                } else {
                    format!("{name}[{}]", ",".repeat(array.rank as usize - 1))
                }
            }
            Var | MVar => {
                let gp_index = t.data as usize;
                self.meta
                    .generic_parameters
                    .get(gp_index)
                    .map(|gp| self.meta.string(gp.name_index).to_string())
                    .unwrap_or_else(|| format!("T{}", gp_index))
            }
            GenericInst => self.render_generic_instance(t.data, depth),
            Class | ValueType => {
                let td = t.data as usize;
                if td < self.meta.type_defs.len() {
                    self.qualified_name(td)
                } else {
                    format!("TypeDefIndex:{td}")
                }
            }
            _ => kind.primitive_name().unwrap_or("object").to_string(),
        }
    }

    fn render_generic_instance(&self, va: u64, depth: usize) -> String {
        match self
            .regs
            .and_then(|r| r.read_struct::<Il2CppGenericClass>(va))
        {
            Some(gc) => self.render_generic_class(&gc, depth),
            None => format!("GenericInst<{va}>"),
        }
    }

    /// Render a generic class reference (from a `GenericClass` record).
    pub fn render_generic_class(&self, gc: &Il2CppGenericClass, depth: usize) -> String {
        if depth > 12 {
            return "?".into();
        }
        let base = match self.regs.and_then(|r| r.read_type_va(gc.type_ptr)) {
            Some(t) => self.render(&t, depth + 1),
            None => "?".into(),
        };
        let mut args = Vec::new();
        if let Some(regs) = self.regs {
            if gc.context.class_inst != 0 {
                if let Some(inst) = regs.read_struct::<Il2CppGenericInst>(gc.context.class_inst) {
                    for i in 0..(inst.type_argc.max(0) as usize).min(16) {
                        let arg = inst
                            .type_argv
                            .checked_add((i as u64) * 8)
                            .and_then(|va| regs.read_u64(va))
                            .and_then(|va| regs.read_type_va(va))
                            .map(|arg| self.render(&arg, depth + 1))
                            .unwrap_or_else(|| "?".into());
                        args.push(arg);
                    }
                }
            }
        }
        if args.is_empty() {
            base
        } else {
            format!("{base}<{}>", args.join(", "))
        }
    }
    /// The type-def index if this type is a class/valuetype/enum.
    pub fn class_index_of(&self, t: &Il2CppType) -> Option<usize> {
        let mut current = *t;
        for _ in 0..12 {
            match TypeKind::from_u8(current.kind)? {
                TypeKind::Class | TypeKind::ValueType | TypeKind::Enum => {
                    let idx = usize::try_from(current.data).ok()?;
                    return (idx < self.meta.type_defs.len()).then_some(idx);
                }
                TypeKind::GenericInst => {
                    let regs = self.regs?;
                    let gc = regs.read_struct::<Il2CppGenericClass>(current.data)?;
                    current = regs.read_type_va(gc.type_ptr)?;
                }
                _ => return None,
            }
        }
        None
    }

    /// Resolve a type-def's declaring (outer) type-def index. In metadata
    /// `declaringTypeIndex` is an index into the `types` array. Without native
    /// types, reverse-map the outer definition's `byvalTypeIndex` instead.
    pub fn declaring_type_def(&self, ti: usize) -> Option<usize> {
        let td = self.meta.type_defs.get(ti)?;
        let raw = td.declaring_type_index;
        if raw < 0 {
            return None;
        }
        if let Some(t) = self.type_at(raw) {
            if let Some(outer) = self.class_index_of(&t) {
                return Some(outer);
            }
        }
        self.meta
            .type_defs
            .iter()
            .position(|td| td.byval_type_index == raw)
    }

    /// Namespace + declaring chain + short name, e.g. `A.B.Outer.Inner`. Unique
    /// per type even for nested/duplicate short names.
    pub fn qualified_name(&self, ti: usize) -> String {
        let chain = self.declaring_types(ti);
        let namespace = chain
            .iter()
            .filter_map(|&i| self.meta.type_defs.get(i))
            .map(|td| self.meta.string(td.namespace_index))
            .find(|ns| !ns.is_empty())
            .unwrap_or("");
        let name = chain
            .iter()
            .map(|&i| self.meta.type_short_name(i))
            .collect::<Vec<_>>()
            .join(".");
        if namespace.is_empty() {
            name
        } else {
            format!("{namespace}.{name}")
        }
    }

    /// Outer-first chain of declaring type short names, e.g. [`Outer`, `Inner`].
    pub fn type_chain(&self, ti: usize) -> Vec<String> {
        let mut chain = self.declaring_types(ti);
        chain.pop();
        chain
            .into_iter()
            .map(|i| self.meta.type_short_name(i).to_string())
            .collect()
    }

    fn declaring_types(&self, ti: usize) -> Vec<usize> {
        let mut chain = vec![ti];
        let mut cur = self.declaring_type_def(ti);
        while let Some(outer) = cur {
            if chain.len() >= 64 || chain.contains(&outer) {
                break;
            }
            chain.push(outer);
            cur = self.declaring_type_def(outer);
        }
        chain.reverse();
        chain
    }

    /// Walk the parent chain of a class type-def collecting field indices,
    /// outer-most base first, and return [(type_index, field_index)] pairs.
    pub fn field_chain(&self, type_index: usize) -> Vec<(usize, usize)> {
        let mut chain = Vec::new();
        let mut cur = Some(type_index);
        let mut guard = 0;
        while let Some(ti) = cur {
            if guard > 32 {
                break;
            }
            guard += 1;
            chain.push(ti);
            let parent = self
                .meta
                .type_defs
                .get(ti)
                .and_then(|td| self.type_at(td.parent_index))
                .and_then(|pt| self.class_index_of(&pt));
            cur = parent;
        }
        chain.reverse();
        let mut out = Vec::new();
        for ti in chain {
            if let Some(td) = self.meta.type_defs.get(ti) {
                for f in td.field_start..td.field_start + td.field_count as i32 {
                    if f >= 0 {
                        out.push((ti, f as usize));
                    }
                }
            }
        }
        out
    }

    pub fn is_static_field(&self, field_index: usize) -> bool {
        // Field attributes live on the Il2CppType referenced by the field.
        self.meta
            .field_defs
            .get(field_index)
            .and_then(|fd| self.type_at(fd.type_index))
            .map(|t| t.attrs & 0x10 != 0) // FIELD_ATTRIBUTE_STATIC
            .unwrap_or(false)
    }

    pub fn is_literal_field(&self, field_index: usize) -> bool {
        self.meta
            .field_defs
            .get(field_index)
            .and_then(|fd| self.type_at(fd.type_index))
            .map(|t| t.attrs & 0x40 != 0) // FIELD_ATTRIBUTE_LITERAL
            .unwrap_or(false)
    }

    /// Decode an enum/primitive constant from `fieldAndParameterDefaultValueData`.
    /// The blob is the bare value encoded per the default-value type
    /// (`Il2CppFieldDefaultValue.typeIndex`); v31 `I4`/`U4`/string lengths use
    /// IL2CPP compressed integers (including its five-byte and sentinel forms).
    pub fn const_value(&self, type_index: i32, data_index: i32) -> Option<String> {
        let section = self.meta.header.field_and_parameter_default_value_data;
        let end = section.offset.checked_add(section.size)? as usize;
        let data = self.meta.bytes.get(section.offset as usize..end)?;
        let mut bytes = data.get(usize::try_from(data_index).ok()?..)?;
        let mut next = |n: usize| -> Option<u64> {
            let mut buf = 0u64;
            for (i, &byte) in bytes.get(..n)?.iter().enumerate() {
                buf |= (byte as u64) << (8 * i);
            }
            bytes = &bytes[n..];
            Some(buf)
        };
        let value_type = self.type_at(type_index)?;
        let kind = TypeKind::from_u8(value_type.kind)?;
        use TypeKind::*;
        Some(match kind {
            Boolean => (next(1)? != 0).to_string(),
            Char => format!("'\\x{:x}'", next(2)? as u16),
            I1 => (next(1)? as u8 as i8).to_string(),
            U1 => next(1)?.to_string(),
            I2 => (next(2)? as u16 as i16).to_string(),
            U2 => next(2)?.to_string(),
            I4 => read_compressed_i32(&mut bytes)?.to_string(),
            U4 => read_compressed_u32(&mut bytes)?.to_string(),
            I8 => (next(8)? as i64).to_string(),
            U8 => next(8)?.to_string(),
            R4 => f32::from_bits(next(4)? as u32).to_string(),
            R8 => f64::from_bits(next(8)?).to_string(),
            TypeKind::String => {
                let len = read_compressed_i32(&mut bytes)?;
                if len == -1 {
                    "null".into()
                } else {
                    let s = bytes.get(..usize::try_from(len).ok()?)?;
                    format!("\"{}\"", std::string::String::from_utf8_lossy(s))
                }
            }
            _ => return None,
        })
    }

    /// Field offset inside the object for `field_index_in_type`, including the
    /// object header, as recorded in `MetadataRegistration.fieldOffsets`.
    /// Returns `None` for static fields and types without an instance layout.
    pub fn field_offset(&self, type_index: usize, field_index_in_type: usize) -> Option<u32> {
        let regs = self.regs?;
        let td = self.meta.type_defs.get(type_index)?;
        let field_index = td.field_start + field_index_in_type as i32;
        let field_attrs = self
            .meta
            .field_defs
            .get(field_index as usize)
            .and_then(|fd| self.type_at(fd.type_index))
            .map(|t| t.attrs)
            .unwrap_or(0);
        if field_attrs & 0x10 != 0 {
            return None;
        }
        let ptr = *regs.field_offsets.get(type_index)?;
        if ptr == 0 {
            return None;
        }
        let raw = regs.read_u32(ptr + field_index_in_type as u64 * 4)? as i32;
        if raw <= 0 {
            return None;
        }
        let mut offset = raw;
        if td.is_value_type() {
            offset -= 16;
        }
        u32::try_from(offset).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::{Section, MAGIC};
    use crate::pe::{PeImage, Section as PeSection};

    fn metadata(defs: &[(&str, &str, i32, i32)]) -> Metadata {
        let mut bytes = vec![0; 256];
        bytes[..4].copy_from_slice(&MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&31i32.to_le_bytes());
        let mut strings = vec![0];
        let mut records = vec![0; defs.len() * 88];
        for (i, &(name, namespace, byval, declaring)) in defs.iter().enumerate() {
            let name_index = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            let namespace_index = strings.len() as u32;
            strings.extend_from_slice(namespace.as_bytes());
            strings.push(0);
            let record = &mut records[i * 88..(i + 1) * 88];
            for (at, value) in [
                (0, name_index),
                (4, namespace_index),
                (8, byval as u32),
                (12, declaring as u32),
                (16, u32::MAX),
                (24, u32::MAX),
            ] {
                record[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
        for (pair, data) in [(2, strings), (19, records)] {
            let at = 8 + pair * 8;
            let offset = bytes.len() as u32;
            bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&(data.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&data);
        }
        Metadata::from_bytes(bytes).unwrap()
    }

    fn registrations() -> Registrations {
        let mut bytes = vec![0; 0x200];
        for (at, value) in [
            (0x80, 0x101020u64),
            (0x88, 0x1010a0),
            (0xa0, 1),
            (0xa8, 0x1010b0),
            (0xb0, 0x101030),
            (0xc0, 0x101030),
        ] {
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes[0xc8] = 3;
        Registrations {
            pe: PeImage {
                bytes,
                image_base: 0x100000,
                sections: vec![PeSection {
                    name: ".rdata".into(),
                    virtual_address: 0x1000,
                    virtual_size: 0x200,
                    raw_pointer: 0,
                    raw_size: 0x200,
                    characteristics: 0x40000000,
                }],
            },
            code_registration_va: 0,
            metadata_registration_va: 0,
            generic_method_pointers: vec![],
            method_pointers: vec![],
            types: vec![
                Il2CppType::from_raw(0, (TypeKind::Class as u32) << 16),
                Il2CppType::from_raw(0, (TypeKind::I4 as u32) << 16),
                Il2CppType::from_raw(0x101080, (TypeKind::GenericInst as u32) << 16),
            ],
            types_va: vec![0x101020, 0x101030, 0x101040],
            field_offsets: vec![],
            type_definition_sizes: vec![],
            generic_insts: vec![],
            module_method_counts: vec![],
        }
    }

    fn constant(kind: TypeKind, blob: &[u8], trailing: &[u8], index: i32) -> Option<String> {
        let mut meta = metadata(&[]);
        meta.header.field_and_parameter_default_value_data = Section {
            offset: meta.bytes.len() as u32,
            size: blob.len() as u32,
        };
        meta.bytes.extend_from_slice(blob);
        meta.bytes.extend_from_slice(trailing);
        let registry = TypeRegistry {
            meta: &meta,
            regs: None,
            types: vec![Some(Il2CppType::from_raw(0, (kind as u32) << 16))],
        };
        registry.const_value(0, index)
    }

    #[test]
    fn compressed_unsigned_boundaries_and_special_forms() {
        for (encoded, expected) in [
            (&[0][..], 0),
            (&[0x7f][..], 0x7f),
            (&[0x80, 0x80][..], 0x80),
            (&[0xbf, 0xff][..], 0x3fff),
            (&[0xc0, 0, 0x40, 0][..], 0x4000),
            (&[0xdf, 0xff, 0xff, 0xff][..], 0x1fff_ffff),
            (&[0xf0, 0, 0, 0, 0x20][..], 0x2000_0000),
            (&[0xf0, 0xfd, 0xff, 0xff, 0xff][..], u32::MAX - 2),
            (&[0xfe][..], u32::MAX - 1),
            (&[0xff][..], u32::MAX),
        ] {
            let mut input = encoded;
            assert_eq!(
                read_compressed_u32(&mut input),
                Some(expected),
                "{encoded:x?}"
            );
            assert!(input.is_empty());
            assert_eq!(
                constant(TypeKind::U4, encoded, &[], 0),
                Some(expected.to_string())
            );
        }
    }

    #[test]
    fn compressed_signed_boundaries() {
        for (encoded, expected) in [
            (&[0][..], 0),
            (&[1][..], -1),
            (&[2][..], 1),
            (&[0x7f][..], -64),
            (&[0x80, 0x80][..], 64),
            (&[0xf0, 0xfd, 0xff, 0xff, 0xff][..], i32::MIN + 1),
            (&[0xfe][..], i32::MAX),
            (&[0xff][..], i32::MIN),
        ] {
            assert_eq!(
                read_compressed_i32(&mut &encoded[..]),
                Some(expected),
                "{encoded:x?}"
            );
            assert_eq!(
                constant(TypeKind::I4, encoded, &[], 0),
                Some(expected.to_string())
            );
        }
    }

    #[test]
    fn compressed_integers_reject_reserved_and_truncated_forms() {
        for encoded in [
            &[][..],
            &[0x80][..],
            &[0xc0, 0, 0][..],
            &[0xf0, 1, 2, 3][..],
            &[0xe0, 0, 0, 0][..],
            &[0xef][..],
            &[0xf1][..],
            &[0xfd][..],
        ] {
            assert_eq!(read_compressed_u32(&mut &encoded[..]), None, "{encoded:x?}");
        }
    }

    #[test]
    fn string_constants_use_signed_lengths_and_null_sentinel() {
        assert_eq!(
            constant(TypeKind::String, &[6, b'a', b'b', b'c'], &[], 0),
            Some("\"abc\"".into())
        );
        assert_eq!(
            constant(TypeKind::String, &[0], &[], 0),
            Some("\"\"".into())
        );
        assert_eq!(
            constant(TypeKind::String, &[1], &[], 0),
            Some("null".into())
        );
        assert_eq!(constant(TypeKind::String, &[3], &[], 0), None);
        assert_eq!(constant(TypeKind::String, &[0xff], &[], 0), None);
    }

    #[test]
    fn constants_cannot_read_outside_the_default_value_blob() {
        assert_eq!(constant(TypeKind::U4, &[0xf0, 1], &[2, 3, 4], 0), None);
        assert_eq!(constant(TypeKind::String, &[6, b'a'], b"bc", 0), None);
        assert_eq!(constant(TypeKind::I8, &[1], &[0; 8], 0), None);
        assert_eq!(constant(TypeKind::U1, &[7], &[8], 1), None);
        assert_eq!(constant(TypeKind::U1, &[7], &[], -1), None);
        assert_eq!(constant(TypeKind::U1, &[7], &[], i32::MAX), None);
    }

    #[test]
    fn qualified_names_inherit_outer_namespace_without_index_domain_casts() {
        let mut meta = metadata(&[
            ("Outer", "A.B", 17, -1),
            ("Inner", "", 42, 17),
            ("Leaf", "", 63, 42),
            ("Other", "", 2, -1),
        ]);
        let registry = TypeRegistry::build(&meta, None);
        assert_eq!(registry.declaring_type_def(1), Some(0));
        assert_eq!(registry.declaring_type_def(2), Some(1));
        assert_eq!(registry.qualified_name(2), "A.B.Outer.Inner.Leaf");
        assert_eq!(registry.type_chain(2), ["Outer", "Inner"]);
        for kind in [TypeKind::Class, TypeKind::ValueType] {
            assert_eq!(
                registry.render(&Il2CppType::from_raw(2, (kind as u32) << 16), 0),
                "A.B.Outer.Inner.Leaf"
            );
        }
        meta.type_defs[1].declaring_type_index = 1; // Not any definition's byval type.
        assert_eq!(TypeRegistry::build(&meta, None).declaring_type_def(1), None);
    }

    #[test]
    fn declaring_cycles_terminate_without_repeating_names() {
        let meta = metadata(&[("Outer", "A", 17, 42), ("Inner", "", 42, 17)]);
        let registry = TypeRegistry::build(&meta, None);
        assert_eq!(registry.qualified_name(1), "A.Outer.Inner");
        assert_eq!(registry.type_chain(1), ["Outer"]);
    }

    #[test]
    fn generic_instances_follow_payload_va_and_context_not_a_vector_index() {
        let mut meta = metadata(&[("Box`1", "App", 0, -1), ("Child", "App", 3, -1)]);
        meta.type_defs[0].field_count = 1;
        meta.type_defs[1].parent_index = 2;
        meta.type_defs[1].field_start = 1;
        meta.type_defs[1].field_count = 1;
        let regs = registrations();
        assert!(regs.generic_insts.is_empty());
        let registry = TypeRegistry::build(&meta, Some(&regs));
        assert_eq!(registry.name_of_index(2), "App.Box`1<int>");
        assert_eq!(registry.class_index_of(&regs.types[2]), Some(0));
        assert_eq!(registry.field_chain(1), [(0, 0), (1, 1)]);
        let gc = regs.read_struct::<Il2CppGenericClass>(0x101080).unwrap();
        assert_eq!(registry.render_generic_class(&gc, 0), "App.Box`1<int>");
    }

    #[test]
    fn array_payload_decodes_element_and_rank_separately_from_szarray() {
        let meta = metadata(&[]);
        let mut regs = registrations();
        let array = Il2CppType::from_raw(0x1010c0, (TypeKind::Array as u32) << 16);
        for (rank, expected) in [(1, "int[*]"), (2, "int[,]"), (3, "int[,,]"), (0, "?")] {
            regs.pe.bytes[0xc8] = rank;
            let registry = TypeRegistry::build(&meta, Some(&regs));
            assert_eq!(registry.render(&array, 0), expected);
            assert_eq!(
                registry.render(
                    &Il2CppType::from_raw(0x101030, (TypeKind::SzArray as u32) << 16),
                    0
                ),
                "int[]"
            );
        }
        let registry = TypeRegistry::build(&meta, Some(&regs));
        assert_eq!(
            registry.render(
                &Il2CppType {
                    data: 0x1011f8,
                    ..array
                },
                0
            ),
            "?"
        );
    }
}
