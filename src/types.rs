//! IL2CPP type system: `Il2CppType` decoding and C#-style type name rendering.
//!
//! `Il2CppType` is a 16-byte record (data pointer + bitfield). The data union
//! means different things per kind:
//! - CLASS / VALUETYPE: type-definition index in metadata
//! - PTR / SZARRAY: type index of the element
//! - VAR / MVAR: generic parameter index
//! - GENERICINST: index into `genericInsts`
//! - ARRAY: index into `arrayTypes`

use crate::metadata::Metadata;
use crate::registrations::{Il2CppGenericClass, Il2CppGenericInst, Registrations};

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
            SzArray | Array => {
                let inner = self.type_from_data(t.data);
                let name = inner
                    .map(|it| self.render(&it, depth + 1))
                    .unwrap_or_else(|| "?".into());
                if kind == SzArray {
                    format!("{name}[]")
                } else {
                    format!("{name}[,]")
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
            GenericInst => self.render_generic_instance(t.data as usize, depth),
            Class | ValueType => {
                let td = t.data as usize;
                if td < self.meta.type_defs.len() {
                    self.meta.type_name(td)
                } else {
                    format!("TypeDefIndex:{td}")
                }
            }
            _ => kind.primitive_name().unwrap_or("object").to_string(),
        }
    }

    fn render_generic_instance(&self, index: usize, depth: usize) -> String {
        let Some(regs) = self.regs else {
            return format!("GenericInst<{index}>");
        };
        let Some((_, gc)) = regs.generic_insts.get(index) else {
            return format!("GenericInst<{index}>");
        };
        let base = match regs.read_type_va(gc.type_ptr) {
            Some(base_t) => {
                let full = self.render(&base_t, depth + 1);
                let short = full.rsplit('.').next().unwrap_or(&full).to_string();
                short
            }
            None => return format!("GenericInst<{index}>"),
        };
        let mut args = Vec::new();
        if gc.context.class_inst != 0 {
            if let Some(inst) = regs.read_struct::<Il2CppGenericInst>(gc.context.class_inst) {
                for i in 0..(inst.type_argc.max(0) as usize).min(16) {
                    match regs
                        .read_u64(inst.type_argv + (i as u64) * 8)
                        .and_then(|va| regs.read_type_va(va))
                    {
                        Some(arg) => args.push(self.render(&arg, depth + 1)),
                        None => args.push("?".into()),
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
                        if let Some(arg) = regs
                            .read_u64(inst.type_argv + (i as u64) * 8)
                            .and_then(|va| regs.read_type_va(va))
                        {
                            args.push(self.render(&arg, depth + 1));
                        }
                    }
                }
            }
        }
        if args.is_empty() {
            base
        } else {
            let short = base.rsplit('.').next().unwrap_or(&base);
            format!("{short}<{}>", args.join(", "))
        }
    }
    /// The type-def index if this type is a class/valuetype/enum.
    pub fn class_index_of(&self, t: &Il2CppType) -> Option<usize> {
        match t.kind as u32 {
            k if k == TypeKind::Class as u32
                || k == TypeKind::ValueType as u32
                || k == TypeKind::Enum as u32 =>
            {
                let idx = t.data as usize;
                (idx < self.meta.type_defs.len()).then_some(idx)
            }
            _ => None,
        }
    }

    /// Resolve a type-def's declaring (outer) type-def index. In metadata
    /// `declaringTypeIndex` is an index into the `types` array; fall back to
    /// treating it as a type-def index when that resolves instead.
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
        if (raw as usize) < self.meta.type_defs.len() {
            Some(raw as usize)
        } else {
            None
        }
    }

    /// Namespace + declaring chain + short name, e.g. `A.B.Outer.Inner`. Unique
    /// per type even for nested/duplicate short names.
    pub fn qualified_name(&self, ti: usize) -> String {
        let mut path = String::new();
        let chain = self.type_chain(ti);
        if !chain.is_empty() {
            path.push_str(&chain.join("."));
            path.push('.');
        }
        if let Some(td) = self.meta.type_defs.get(ti) {
            let ns = self.meta.string(td.namespace_index);
            if !ns.is_empty() {
                path.push_str(ns);
                path.push('.');
            }
        }
        path.push_str(self.meta.type_short_name(ti));
        path
    }

    /// Outer-first chain of declaring type short names, e.g. [`Outer`, `Inner`].
    pub fn type_chain(&self, ti: usize) -> Vec<String> {
        let mut chain = Vec::new();
        let mut cur = self.declaring_type_def(ti);
        let mut guard = 0;
        while let Some(outer) = cur {
            if guard > 64 {
                break;
            }
            guard += 1;
            chain.push(self.meta.type_short_name(outer).to_string());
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
    /// (`Il2CppFieldDefaultValue.typeIndex`); `I4`/`U4`/strings use ECMA-335
    /// compressed encodings on metadata v29+.
    pub fn const_value(&self, type_index: i32, data_index: i32) -> Option<String> {
        let base = self.meta.header.field_and_parameter_default_value_data.offset as usize
            + data_index.max(0) as usize;
        let bytes = &self.meta.bytes;
        let mut pos = base;
        let mut next = |n: usize| -> Option<u64> {
            let mut buf = 0u64;
            for i in 0..n {
                let byte = *bytes.get(pos + i)? as u64;
                buf |= byte << (8 * i);
            }
            pos += n;
            Some(buf)
        };
        let compressed_u32 = |pos: &mut usize| -> Option<u32> {
            let b0 = *bytes.get(*pos)? as u32;
            *pos += 1;
            Some(if b0 & 0x80 == 0 {
                b0
            } else if b0 & 0xC0 == 0x80 {
                let b1 = *bytes.get(*pos)? as u32;
                *pos += 1;
                ((b0 & 0x3f) << 8) | b1
            } else {
                let b1 = *bytes.get(*pos)? as u32;
                let b2 = *bytes.get(*pos + 1)? as u32;
                let b3 = *bytes.get(*pos + 2)? as u32;
                *pos += 3;
                ((b0 & 0x1f) << 24) | (b1 << 16) | (b2 << 8) | b3
            })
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
            I4 => {
                let v = compressed_u32(&mut pos)?;
                (if v & 1 != 0 { -((v >> 1) as i32) - 1 } else { (v >> 1) as i32 }).to_string()
            }
            U4 => compressed_u32(&mut pos)?.to_string(),
            I8 => (next(8)? as i64).to_string(),
            U8 => next(8)?.to_string(),
            R4 => f32::from_bits(next(4)? as u32).to_string(),
            R8 => f64::from_bits(next(8)?).to_string(),
            TypeKind::String => {
                let len = compressed_u32(&mut pos)? as i32;
                if len < 0 {
                    "null".into()
                } else {
                    let s = bytes.get(pos..pos + len as usize)?;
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
