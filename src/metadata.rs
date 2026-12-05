//! Parser for `global-metadata.dat` (validated IL2CPP metadata v31 only).
//!
//! The file starts with a magic (`0xFAB11BAF`), a version, and a header of
//! (offset, size) pairs for every metadata section. Section entries are fixed
//! size records whose layout depends on the metadata version. Other versions
//! are rejected rather than interpreted using an unvalidated layout.

use std::path::Path;

pub const MAGIC: u32 = 0xFAB1_1BAF;

// Header order and record sizes for v31; byte blobs have a stride of one.
const SECTION_LAYOUT: [(&str, u32); 31] = [
    ("stringLiteral", 8),
    ("stringLiteralData", 1),
    ("string", 1),
    ("events", 24),
    ("properties", 20),
    ("methods", 36),
    ("parameterDefaultValues", 12),
    ("fieldDefaultValues", 12),
    ("fieldAndParameterDefaultValueData", 1),
    ("fieldMarshaledSizes", 12),
    ("parameters", 12),
    ("fields", 12),
    ("genericParameters", 16),
    ("genericParameterConstraints", 4),
    ("genericContainers", 16),
    ("nestedTypes", 4),
    ("interfaces", 4),
    ("vtableMethods", 4),
    ("interfaceOffsets", 8),
    ("typeDefinitions", 88),
    ("images", 40),
    ("assemblies", 64),
    ("fieldRefs", 8),
    ("referencedAssemblies", 4),
    ("attributeData", 1),
    ("attributeDataRanges", 8),
    ("unresolvedVirtualCallParameterTypes", 4),
    ("unresolvedVirtualCallParameterRanges", 8),
    ("windowsRuntimeTypeNames", 8),
    ("windowsRuntimeStrings", 1),
    ("exportedTypeDefinitions", 4),
];
const HEADER_SIZE: usize = 8 + SECTION_LAYOUT.len() * 8;

#[derive(Debug, Clone, Copy)]
pub struct Section {
    pub offset: u32,
    pub size: u32,
}

impl Section {
    fn data<'a>(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(self.size)?;
        bytes.get(self.offset as usize..end as usize)
    }
}

#[derive(Debug, Clone)]
pub struct Header {
    pub string_literal: Section,
    pub string_literal_data: Section,
    pub string: Section,
    pub events: Section,
    pub properties: Section,
    pub methods: Section,
    pub parameter_default_values: Section,
    pub field_default_values: Section,
    pub field_and_parameter_default_value_data: Section,
    pub field_marshaled_sizes: Section,
    pub parameters: Section,
    pub fields: Section,
    pub generic_parameters: Section,
    pub generic_parameter_constraints: Section,
    pub generic_containers: Section,
    pub nested_types: Section,
    pub interfaces: Section,
    pub vtable_methods: Section,
    pub interface_offsets: Section,
    pub type_definitions: Section,
    pub images: Section,
    pub assemblies: Section,
    pub field_refs: Section,
    pub referenced_assemblies: Section,
    pub attribute_data: Section,
    pub attribute_data_ranges: Section,
    pub unresolved_virtual_call_parameter_types: Section,
    pub unresolved_virtual_call_parameter_ranges: Section,
    pub windows_runtime_type_names: Section,
    pub windows_runtime_strings: Section,
    pub exported_type_definitions: Section,
}

#[derive(Debug, Clone, Copy)]
pub struct ImageDef {
    pub name_index: u32,
    pub assembly_index: i32,
    pub type_start: i32,
    pub type_count: u32,
    pub exported_type_start: i32,
    pub exported_type_count: u32,
    pub entry_point_index: i32,
    pub token: u32,
    pub custom_attribute_start: i32,
    pub custom_attribute_count: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct AssemblyName {
    pub name_index: u32,
    pub culture_index: u32,
    pub public_key_index: u32,
    pub hash_alg: u32,
    pub hash_len: i32,
    pub flags: u32,
    pub major: i32,
    pub minor: i32,
    pub build: i32,
    pub revision: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct AssemblyDef {
    pub image_index: i32,
    pub token: u32,
    pub referenced_assembly_start: i32,
    pub referenced_assembly_count: i32,
    pub name: AssemblyName,
}

#[derive(Debug, Clone, Copy)]
pub struct TypeDef {
    pub name_index: u32,
    pub namespace_index: u32,
    pub byval_type_index: i32,
    pub declaring_type_index: i32,
    pub parent_index: i32,
    pub element_type_index: i32,
    pub generic_container_index: i32,
    pub flags: u32,
    pub field_start: i32,
    pub method_start: i32,
    pub event_start: i32,
    pub property_start: i32,
    pub nested_types_start: i32,
    pub interfaces_start: i32,
    pub vtable_start: i32,
    pub interface_offsets_start: i32,
    pub method_count: u16,
    pub property_count: u16,
    pub field_count: u16,
    pub event_count: u16,
    pub nested_type_count: u16,
    pub vtable_count: u16,
    pub interfaces_count: u16,
    pub interface_offsets_count: u16,
    pub bitfield: u32,
    pub token: u32,
}

impl TypeDef {
    pub fn is_value_type(&self) -> bool {
        self.bitfield & 1 != 0
    }

    pub fn is_enum(&self) -> bool {
        (self.bitfield >> 1) & 1 != 0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MethodDef {
    pub name_index: u32,
    pub declaring_type: i32,
    pub return_type: i32,
    pub return_parameter_token: i32,
    pub parameter_start: i32,
    pub generic_container_index: i32,
    pub token: u32,
    pub flags: u16,
    pub iflags: u16,
    pub slot: u16,
    pub parameter_count: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct FieldDef {
    pub name_index: u32,
    pub type_index: i32,
    pub token: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ParameterDef {
    pub name_index: u32,
    pub token: u32,
    pub type_index: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct PropertyDef {
    pub name_index: u32,
    pub get: i32,
    pub set: i32,
    pub attrs: u32,
    pub token: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct EventDef {
    pub name_index: u32,
    pub type_index: i32,
    pub add: i32,
    pub remove: i32,
    pub raise: i32,
    pub token: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct GenericContainer {
    pub owner_index: i32,
    pub type_argc: i32,
    pub is_method: i32,
    pub generic_parameter_start: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct GenericParameter {
    pub owner_index: i32,
    pub name_index: u32,
    pub constraints_start: i16,
    pub constraints_count: i16,
    pub num: u16,
    pub flags: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct StringLiteral {
    pub length: u32,
    pub data_index: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct FieldDefaultValue {
    pub field_index: i32,
    pub type_index: i32,
    pub data_index: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct ParameterDefaultValue {
    pub parameter_index: i32,
    pub type_index: i32,
    pub data_index: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct AttributeDataRange {
    pub token: u32,
    pub start_offset: u32,
}

fn read_u32_at(bytes: &[u8], at: usize) -> Result<u32, String> {
    let end = at
        .checked_add(4)
        .ok_or_else(|| format!("metadata offset overflow at {at:#x}"))?;
    bytes
        .get(at..end)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| format!("metadata truncated at {at:#x}"))
}

fn read_i32_at(bytes: &[u8], at: usize) -> Result<i32, String> {
    read_u32_at(bytes, at).map(|v| v as i32)
}

fn read_u16_at(bytes: &[u8], at: usize) -> Result<u16, String> {
    let end = at
        .checked_add(2)
        .ok_or_else(|| format!("metadata offset overflow at {at:#x}"))?;
    bytes
        .get(at..end)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| format!("metadata truncated at {at:#x}"))
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Cursor { bytes, pos }
    }

    fn u32(&mut self) -> Result<u32, String> {
        let v = read_u32_at(self.bytes, self.pos)?;
        self.pos += 4;
        Ok(v)
    }

    fn i32(&mut self) -> Result<i32, String> {
        self.u32().map(|v| v as i32)
    }

    fn u16(&mut self) -> Result<u16, String> {
        let v = read_u16_at(self.bytes, self.pos)?;
        self.pos += 2;
        Ok(v)
    }

    fn i16(&mut self) -> Result<i16, String> {
        self.u16().map(|v| v as i16)
    }
}

pub struct Metadata {
    pub bytes: Vec<u8>,
    pub version: i32,
    pub header: Header,
    pub image_defs: Vec<ImageDef>,
    pub assembly_defs: Vec<AssemblyDef>,
    pub type_defs: Vec<TypeDef>,
    pub method_defs: Vec<MethodDef>,
    pub field_defs: Vec<FieldDef>,
    pub parameter_defs: Vec<ParameterDef>,
    pub property_defs: Vec<PropertyDef>,
    pub event_defs: Vec<EventDef>,
    pub generic_containers: Vec<GenericContainer>,
    pub generic_parameters: Vec<GenericParameter>,
    pub interface_indices: Vec<i32>,
    pub nested_type_indices: Vec<i32>,
    pub string_literals: Vec<StringLiteral>,
    pub field_default_values: Vec<FieldDefaultValue>,
    pub parameter_default_values: Vec<ParameterDefaultValue>,
    pub attribute_data_ranges: Vec<AttributeDataRange>,
}

impl Metadata {
    pub fn load(path: &Path) -> Result<Metadata, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        Metadata::from_bytes(bytes)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Metadata, String> {
        if bytes.len() < 8 {
            return Err("metadata file too small".into());
        }
        let magic = read_u32_at(&bytes, 0)?;
        if magic != MAGIC {
            return Err(format!(
                "bad metadata magic {magic:#x} (expected {MAGIC:#x}) - file obfuscated?"
            ));
        }
        let version = read_i32_at(&bytes, 4)?;
        if version != 31 {
            return Err(format!(
                "detected metadata v{version}; this parser supports v31; use a parser validated for the detected version"
            ));
        }

        if bytes.len() < HEADER_SIZE {
            return Err("metadata header truncated".into());
        }
        let mut pairs = Vec::with_capacity(SECTION_LAYOUT.len());
        for (i, &(name, stride)) in SECTION_LAYOUT.iter().enumerate() {
            let at = 8 + i * 8;
            let section = Section {
                offset: read_u32_at(&bytes, at)?,
                size: read_u32_at(&bytes, at + 4)?,
            };
            if section.offset.checked_add(section.size).is_none() {
                return Err(format!("metadata section '{name}' range overflows"));
            }
            if section.data(&bytes).is_none() {
                return Err(format!("metadata section '{name}' out of bounds"));
            }
            if section.size != 0 && (section.offset as usize) < HEADER_SIZE {
                return Err(format!("metadata section '{name}' overlaps the header"));
            }
            if section.size % stride != 0 {
                return Err(format!(
                    "metadata section '{name}' size {} is not divisible by record size {stride}",
                    section.size
                ));
            }
            pairs.push(section);
        }
        let header = Header {
            string_literal: pairs[0],
            string_literal_data: pairs[1],
            string: pairs[2],
            events: pairs[3],
            properties: pairs[4],
            methods: pairs[5],
            parameter_default_values: pairs[6],
            field_default_values: pairs[7],
            field_and_parameter_default_value_data: pairs[8],
            field_marshaled_sizes: pairs[9],
            parameters: pairs[10],
            fields: pairs[11],
            generic_parameters: pairs[12],
            generic_parameter_constraints: pairs[13],
            generic_containers: pairs[14],
            nested_types: pairs[15],
            interfaces: pairs[16],
            vtable_methods: pairs[17],
            interface_offsets: pairs[18],
            type_definitions: pairs[19],
            images: pairs[20],
            assemblies: pairs[21],
            field_refs: pairs[22],
            referenced_assemblies: pairs[23],
            attribute_data: pairs[24],
            attribute_data_ranges: pairs[25],
            unresolved_virtual_call_parameter_types: pairs[26],
            unresolved_virtual_call_parameter_ranges: pairs[27],
            windows_runtime_type_names: pairs[28],
            windows_runtime_strings: pairs[29],
            exported_type_definitions: pairs[30],
        };
        let image_defs = Self::read_images(&bytes, &header)?;
        let assembly_defs = Self::read_assemblies(&bytes, &header)?;
        let type_defs = Self::read_type_defs(&bytes, &header)?;
        let method_defs = Self::read_method_defs(&bytes, &header)?;
        let field_defs = Self::read_field_defs(&bytes, &header)?;
        let parameter_defs = Self::read_parameter_defs(&bytes, &header)?;
        let property_defs = Self::read_property_defs(&bytes, &header)?;
        let event_defs = Self::read_event_defs(&bytes, &header)?;
        let generic_containers = Self::read_generic_containers(&bytes, &header)?;
        let generic_parameters = Self::read_generic_parameters(&bytes, &header)?;
        let interface_indices = Self::read_i32_array(&bytes, header.interfaces)?;
        let nested_type_indices = Self::read_i32_array(&bytes, header.nested_types)?;
        let string_literals = Self::read_string_literals(&bytes, &header)?;
        let field_default_values = Self::read_field_default_values(&bytes, &header)?;
        let parameter_default_values = Self::read_parameter_default_values(&bytes, &header)?;
        let attribute_data_ranges = Self::read_attribute_data_ranges(&bytes, &header)?;

        Ok(Metadata {
            bytes,
            version,
            header,
            image_defs,
            assembly_defs,
            type_defs,
            method_defs,
            field_defs,
            parameter_defs,
            property_defs,
            event_defs,
            generic_containers,
            generic_parameters,
            interface_indices,
            nested_type_indices,
            string_literals,
            field_default_values,
            parameter_default_values,
            attribute_data_ranges,
        })
    }

    fn read_images(bytes: &[u8], header: &Header) -> Result<Vec<ImageDef>, String> {
        let entry = 40usize;
        let count = header.images.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut c = Cursor::new(bytes, header.images.offset as usize + i * entry);
            out.push(ImageDef {
                name_index: c.u32()?,
                assembly_index: c.i32()?,
                type_start: c.i32()?,
                type_count: c.u32()?,
                exported_type_start: c.i32()?,
                exported_type_count: c.u32()?,
                entry_point_index: c.i32()?,
                token: c.u32()?,
                custom_attribute_start: c.i32()?,
                custom_attribute_count: c.u32()?,
            });
        }
        Ok(out)
    }

    fn read_assemblies(bytes: &[u8], header: &Header) -> Result<Vec<AssemblyDef>, String> {
        let entry = 64usize;
        let count = header.assemblies.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut c = Cursor::new(bytes, header.assemblies.offset as usize + i * entry);
            let image_index = c.i32()?;
            let token = c.u32()?;
            let referenced_assembly_start = c.i32()?;
            let referenced_assembly_count = c.i32()?;
            let name = AssemblyName {
                name_index: c.u32()?,
                culture_index: c.u32()?,
                public_key_index: c.u32()?,
                hash_alg: c.u32()?,
                hash_len: c.i32()?,
                flags: c.u32()?,
                major: c.i32()?,
                minor: c.i32()?,
                build: c.i32()?,
                revision: c.i32()?,
            };
            out.push(AssemblyDef {
                image_index,
                token,
                referenced_assembly_start,
                referenced_assembly_count,
                name,
            });
        }
        Ok(out)
    }

    fn read_type_defs(bytes: &[u8], header: &Header) -> Result<Vec<TypeDef>, String> {
        let entry = 88usize;
        let count = header.type_definitions.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut c = Cursor::new(bytes, header.type_definitions.offset as usize + i * entry);
            out.push(TypeDef {
                name_index: c.u32()?,
                namespace_index: c.u32()?,
                byval_type_index: c.i32()?,
                declaring_type_index: c.i32()?,
                parent_index: c.i32()?,
                element_type_index: c.i32()?,
                generic_container_index: c.i32()?,
                flags: c.u32()?,
                field_start: c.i32()?,
                method_start: c.i32()?,
                event_start: c.i32()?,
                property_start: c.i32()?,
                nested_types_start: c.i32()?,
                interfaces_start: c.i32()?,
                vtable_start: c.i32()?,
                interface_offsets_start: c.i32()?,
                method_count: c.u16()?,
                property_count: c.u16()?,
                field_count: c.u16()?,
                event_count: c.u16()?,
                nested_type_count: c.u16()?,
                vtable_count: c.u16()?,
                interfaces_count: c.u16()?,
                interface_offsets_count: c.u16()?,
                bitfield: c.u32()?,
                token: c.u32()?,
            });
        }
        Ok(out)
    }

    fn read_method_defs(bytes: &[u8], header: &Header) -> Result<Vec<MethodDef>, String> {
        let entry = 36usize;
        let count = header.methods.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut c = Cursor::new(bytes, header.methods.offset as usize + i * entry);
            let name_index = c.u32()?;
            let declaring_type = c.i32()?;
            let return_type = c.i32()?;
            let return_parameter_token = c.i32()?;
            let parameter_start = c.i32()?;
            let generic_container_index = c.i32()?;
            let token = c.u32()?;
            let flags = c.u16()?;
            let iflags = c.u16()?;
            let slot = c.u16()?;
            let parameter_count = c.u16()?;
            out.push(MethodDef {
                name_index,
                declaring_type,
                return_type,
                return_parameter_token,
                parameter_start,
                generic_container_index,
                token,
                flags,
                iflags,
                slot,
                parameter_count,
            });
        }
        Ok(out)
    }

    fn read_field_defs(bytes: &[u8], header: &Header) -> Result<Vec<FieldDef>, String> {
        let entry = 12usize;
        let count = header.fields.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut c = Cursor::new(bytes, header.fields.offset as usize + i * entry);
            out.push(FieldDef {
                name_index: c.u32()?,
                type_index: c.i32()?,
                token: c.u32()?,
            });
        }
        Ok(out)
    }

    fn read_parameter_defs(bytes: &[u8], header: &Header) -> Result<Vec<ParameterDef>, String> {
        let entry = 12usize;
        let count = header.parameters.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut c = Cursor::new(bytes, header.parameters.offset as usize + i * entry);
            out.push(ParameterDef {
                name_index: c.u32()?,
                token: c.u32()?,
                type_index: c.i32()?,
            });
        }
        Ok(out)
    }

    fn read_property_defs(bytes: &[u8], header: &Header) -> Result<Vec<PropertyDef>, String> {
        let entry = 20usize;
        let count = header.properties.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut c = Cursor::new(bytes, header.properties.offset as usize + i * entry);
            out.push(PropertyDef {
                name_index: c.u32()?,
                get: c.i32()?,
                set: c.i32()?,
                attrs: c.u32()?,
                token: c.u32()?,
            });
        }
        Ok(out)
    }

    fn read_event_defs(bytes: &[u8], header: &Header) -> Result<Vec<EventDef>, String> {
        let entry = 24usize;
        let count = header.events.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut c = Cursor::new(bytes, header.events.offset as usize + i * entry);
            out.push(EventDef {
                name_index: c.u32()?,
                type_index: c.i32()?,
                add: c.i32()?,
                remove: c.i32()?,
                raise: c.i32()?,
                token: c.u32()?,
            });
        }
        Ok(out)
    }

    fn read_generic_containers(
        bytes: &[u8],
        header: &Header,
    ) -> Result<Vec<GenericContainer>, String> {
        let entry = 16usize;
        let count = header.generic_containers.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut c = Cursor::new(bytes, header.generic_containers.offset as usize + i * entry);
            out.push(GenericContainer {
                owner_index: c.i32()?,
                type_argc: c.i32()?,
                is_method: c.i32()?,
                generic_parameter_start: c.i32()?,
            });
        }
        Ok(out)
    }

    fn read_generic_parameters(
        bytes: &[u8],
        header: &Header,
    ) -> Result<Vec<GenericParameter>, String> {
        let entry = 16usize;
        let count = header.generic_parameters.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut c = Cursor::new(bytes, header.generic_parameters.offset as usize + i * entry);
            out.push(GenericParameter {
                owner_index: c.i32()?,
                name_index: c.u32()?,
                constraints_start: c.i16()?,
                constraints_count: c.i16()?,
                num: c.u16()?,
                flags: c.u16()?,
            });
        }
        Ok(out)
    }

    fn read_i32_array(bytes: &[u8], section: Section) -> Result<Vec<i32>, String> {
        let count = section.size as usize / 4;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            out.push(read_i32_at(bytes, section.offset as usize + i * 4)?);
        }
        Ok(out)
    }

    fn read_string_literals(bytes: &[u8], header: &Header) -> Result<Vec<StringLiteral>, String> {
        let entry = 8usize;
        let count = header.string_literal.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let at = header.string_literal.offset as usize + i * entry;
            out.push(StringLiteral {
                length: read_u32_at(bytes, at)?,
                data_index: read_i32_at(bytes, at + 4)?,
            });
        }
        Ok(out)
    }

    fn read_field_default_values(
        bytes: &[u8],
        header: &Header,
    ) -> Result<Vec<FieldDefaultValue>, String> {
        let entry = 12usize;
        let count = header.field_default_values.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let at = header.field_default_values.offset as usize + i * entry;
            out.push(FieldDefaultValue {
                field_index: read_i32_at(bytes, at)?,
                type_index: read_i32_at(bytes, at + 4)?,
                data_index: read_i32_at(bytes, at + 8)?,
            });
        }
        Ok(out)
    }

    fn read_parameter_default_values(
        bytes: &[u8],
        header: &Header,
    ) -> Result<Vec<ParameterDefaultValue>, String> {
        let entry = 12usize;
        let count = header.parameter_default_values.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let at = header.parameter_default_values.offset as usize + i * entry;
            out.push(ParameterDefaultValue {
                parameter_index: read_i32_at(bytes, at)?,
                type_index: read_i32_at(bytes, at + 4)?,
                data_index: read_i32_at(bytes, at + 8)?,
            });
        }
        Ok(out)
    }

    fn read_attribute_data_ranges(
        bytes: &[u8],
        header: &Header,
    ) -> Result<Vec<AttributeDataRange>, String> {
        let entry = 8usize;
        let count = header.attribute_data_ranges.size as usize / entry;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let at = header.attribute_data_ranges.offset as usize + i * entry;
            out.push(AttributeDataRange {
                token: read_u32_at(bytes, at)?,
                start_offset: read_u32_at(bytes, at + 4)?,
            });
        }
        Ok(out)
    }

    /// Resolve a string table index to a NUL-terminated UTF-8 string.
    pub fn string(&self, index: u32) -> &str {
        let Some(table) = self.header.string.data(&self.bytes) else {
            return "";
        };
        let Some(slice) = table.get(index as usize..) else {
            return "";
        };
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        std::str::from_utf8(&slice[..end]).unwrap_or("")
    }

    pub fn string_literal(&self, index: usize) -> Option<&str> {
        let lit = self.string_literals.get(index)?;
        let data = self.header.string_literal_data.data(&self.bytes)?;
        let start = usize::try_from(lit.data_index).ok()?;
        let end = start.checked_add(lit.length as usize)?;
        data.get(start..end)
            .and_then(|s| std::str::from_utf8(s).ok())
    }

    /// Type name including namespace, e.g. `Assets.Api.Client.StatusView`.
    pub fn type_name(&self, type_index: usize) -> String {
        let Some(t) = self.type_defs.get(type_index) else {
            return String::new();
        };
        let name = self.string(t.name_index);
        let ns = self.string(t.namespace_index);
        if ns.is_empty() {
            name.to_string()
        } else {
            format!("{ns}.{name}")
        }
    }

    pub fn type_short_name(&self, type_index: usize) -> &str {
        self.type_defs
            .get(type_index)
            .map(|t| self.string(t.name_index))
            .unwrap_or("")
    }

    pub fn method_name(&self, method_index: usize) -> &str {
        self.method_defs
            .get(method_index)
            .map(|m| self.string(m.name_index))
            .unwrap_or("")
    }

    pub fn field_name(&self, field_index: usize) -> &str {
        self.field_defs
            .get(field_index)
            .map(|f| self.string(f.name_index))
            .unwrap_or("")
    }

    pub fn image_of_type(&self, type_index: usize) -> Option<usize> {
        let ti = i64::try_from(type_index).ok()?;
        self.image_defs.iter().position(|img| {
            img.type_start >= 0
                && ti >= i64::from(img.type_start)
                && ti < i64::from(img.type_start) + i64::from(img.type_count)
        })
    }

    pub fn image_name(&self, image_index: usize) -> &str {
        self.image_defs
            .get(image_index)
            .map(|img| self.string(img.name_index))
            .unwrap_or("")
    }

    /// Resolve the nested type's outer chain, e.g. [`Outer`, `Inner`].
    pub fn declaring_chain(&self, type_index: usize) -> Vec<String> {
        let mut chain = Vec::new();
        let mut cur = self
            .type_defs
            .get(type_index)
            .map(|t| t.declaring_type_index)
            .unwrap_or(-1);
        let mut guard = 0;
        while cur >= 0 && guard < 64 {
            chain.push(self.type_short_name(cur as usize).to_string());
            cur = self
                .type_defs
                .get(cur as usize)
                .map(|t| t.declaring_type_index)
                .unwrap_or(-1);
            guard += 1;
        }
        chain.reverse();
        chain
    }

    pub fn field_default_value(&self, field_index: usize) -> Option<FieldDefaultValue> {
        let field_index = i32::try_from(field_index).ok()?;
        self.field_default_values
            .iter()
            .find(|v| v.field_index == field_index)
            .copied()
    }

    pub fn default_value_data(&self, data_index: i32, len: usize) -> Option<&[u8]> {
        let data = self
            .header
            .field_and_parameter_default_value_data
            .data(&self.bytes)?;
        let start = usize::try_from(data_index).ok()?;
        data.get(start..start.checked_add(len)?)
    }

    pub fn generic_parameters_of(&self, container_index: i32) -> Vec<GenericParameter> {
        if container_index < 0 {
            return Vec::new();
        }
        let Some(container) = self.generic_containers.get(container_index as usize) else {
            return Vec::new();
        };
        let start = container.generic_parameter_start.max(0) as usize;
        let Some(end) = start.checked_add(container.type_argc.max(0) as usize) else {
            return Vec::new();
        };
        self.generic_parameters
            .get(start..end.min(self.generic_parameters.len()))
            .map(|s| s.to_vec())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_v31() -> Vec<u8> {
        let mut bytes = vec![0; HEADER_SIZE];
        bytes[..4].copy_from_slice(&MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&31i32.to_le_bytes());
        bytes
    }

    fn set_section(bytes: &mut [u8], index: usize, offset: u32, size: u32) {
        let at = 8 + index * 8;
        bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
    }

    fn add_section(bytes: &mut Vec<u8>, index: usize, data: &[u8]) -> usize {
        let offset = bytes.len();
        set_section(bytes, index, offset as u32, data.len() as u32);
        bytes.extend_from_slice(data);
        offset
    }

    #[test]
    fn rejects_garbage() {
        match Metadata::from_bytes(vec![0u8; 64]) {
            Ok(_) => panic!("garbage metadata accepted"),
            Err(err) => assert!(err.contains("magic")),
        }
    }

    #[test]
    fn accepts_complete_v31_header_with_empty_sections() {
        let mut bytes = empty_v31();
        for i in 0..SECTION_LAYOUT.len() {
            set_section(&mut bytes, i, HEADER_SIZE as u32, 0);
        }
        let metadata = Metadata::from_bytes(bytes).unwrap();
        assert_eq!(metadata.version, 31);
        assert!(metadata.image_defs.is_empty());
        assert!(metadata.method_defs.is_empty());
        assert_eq!(metadata.string(0), "");
    }

    #[test]
    fn reads_complete_v31_record_sections() {
        let mut bytes = empty_v31();
        let mut method_offset = 0;
        for (i, &(_, stride)) in SECTION_LAYOUT.iter().enumerate() {
            let offset = add_section(&mut bytes, i, &vec![0; stride as usize * 2]);
            if i == 5 {
                method_offset = offset;
            }
        }
        bytes[method_offset + 36 + 12..method_offset + 36 + 16]
            .copy_from_slice(&0x1234i32.to_le_bytes());
        let metadata = Metadata::from_bytes(bytes).unwrap();
        assert_eq!(metadata.image_defs.len(), 2);
        assert_eq!(metadata.assembly_defs.len(), 2);
        assert_eq!(metadata.type_defs.len(), 2);
        assert_eq!(metadata.method_defs.len(), 2);
        assert_eq!(metadata.method_defs[1].return_parameter_token, 0x1234);
        assert_eq!(metadata.field_defs.len(), 2);
        assert_eq!(metadata.parameter_defs.len(), 2);
        assert_eq!(metadata.property_defs.len(), 2);
        assert_eq!(metadata.event_defs.len(), 2);
        assert_eq!(metadata.generic_containers.len(), 2);
        assert_eq!(metadata.generic_parameters.len(), 2);
        assert_eq!(metadata.interface_indices.len(), 2);
        assert_eq!(metadata.nested_type_indices.len(), 2);
        assert_eq!(metadata.string_literals.len(), 2);
        assert_eq!(metadata.field_default_values.len(), 2);
        assert_eq!(metadata.parameter_default_values.len(), 2);
        assert_eq!(metadata.attribute_data_ranges.len(), 2);
    }

    #[test]
    fn rejects_unvalidated_metadata_versions() {
        for version in [-1i32, 24, 27, 28, 29, 30, 32, i32::MAX] {
            let mut bytes = empty_v31();
            bytes[4..8].copy_from_slice(&version.to_le_bytes());
            let err = Metadata::from_bytes(bytes).err().unwrap();
            assert!(
                err.contains(&format!(
                    "detected metadata v{version}; this parser supports v31"
                )),
                "{err}"
            );
        }
    }

    #[test]
    fn rejects_every_truncated_header() {
        let bytes = empty_v31();
        for len in 0..HEADER_SIZE {
            assert!(
                Metadata::from_bytes(bytes[..len].to_vec()).is_err(),
                "length {len}"
            );
        }
    }

    #[test]
    fn rejects_truncated_images_without_panicking() {
        let mut bytes = empty_v31();
        set_section(&mut bytes, 20, 256, 40);
        let err = Metadata::from_bytes(bytes).err().unwrap();
        assert!(err.contains("'images' out of bounds"), "{err}");
    }

    #[test]
    fn rejects_out_of_bounds_ranges_for_every_section() {
        for (i, &(name, stride)) in SECTION_LAYOUT.iter().enumerate() {
            for (offset, size) in [(HEADER_SIZE as u32, stride), (HEADER_SIZE as u32 + 1, 0)] {
                let mut bytes = empty_v31();
                set_section(&mut bytes, i, offset, size);
                let err = Metadata::from_bytes(bytes).err().unwrap();
                assert!(err.contains(name) && err.contains("out of bounds"), "{err}");
            }
        }
    }

    #[test]
    fn rejects_overflowing_section_ranges() {
        for (i, &(name, stride)) in SECTION_LAYOUT.iter().enumerate() {
            let mut bytes = empty_v31();
            set_section(&mut bytes, i, u32::MAX - stride + 1, stride);
            let err = Metadata::from_bytes(bytes).err().unwrap();
            assert!(err.contains(name) && err.contains("overflows"), "{err}");
        }
    }

    #[test]
    fn rejects_partial_records_for_every_fixed_record_section() {
        for (i, &(name, stride)) in SECTION_LAYOUT.iter().enumerate() {
            if stride == 1 {
                continue;
            }
            for size in [stride - 1, stride + 1] {
                let mut bytes = empty_v31();
                add_section(&mut bytes, i, &vec![0; size as usize]);
                let err = Metadata::from_bytes(bytes).err().unwrap();
                assert!(err.contains(name) && err.contains("not divisible"), "{err}");
            }
        }
    }

    #[test]
    fn rejects_sections_overlapping_the_header() {
        let mut bytes = empty_v31();
        set_section(&mut bytes, 0, 8, 8);
        let err = Metadata::from_bytes(bytes).err().unwrap();
        assert!(err.contains("overlaps the header"), "{err}");
    }

    #[test]
    fn data_access_stays_within_its_section() {
        let mut bytes = empty_v31();
        let mut literal = Vec::new();
        literal.extend_from_slice(&3u32.to_le_bytes());
        literal.extend_from_slice(&0i32.to_le_bytes());
        add_section(&mut bytes, 0, &literal);
        add_section(&mut bytes, 1, b"lit");
        add_section(&mut bytes, 8, &[1, 2]);
        add_section(&mut bytes, 2, b"name\0");
        let mut metadata = Metadata::from_bytes(bytes).unwrap();
        assert_eq!(metadata.string(0), "name");
        assert_eq!(metadata.string(u32::MAX), "");
        assert_eq!(metadata.string_literal(0), Some("lit"));
        assert_eq!(metadata.default_value_data(0, 2), Some(&[1, 2][..]));
        assert_eq!(metadata.default_value_data(1, 2), None);
        assert_eq!(metadata.default_value_data(-1, 1), None);
        assert_eq!(metadata.default_value_data(1, usize::MAX), None);
        metadata.string_literals[0].length = 4;
        assert_eq!(metadata.string_literal(0), None);
        metadata.string_literals[0].length = 1;
        metadata.string_literals[0].data_index = -1;
        assert_eq!(metadata.string_literal(0), None);
        metadata.header.string.offset = u32::MAX;
        assert_eq!(metadata.string(1), "");
    }

    #[test]
    fn image_lookup_handles_large_ranges_without_overflow() {
        let mut bytes = empty_v31();
        let mut image = vec![0; 40];
        image[8..12].copy_from_slice(&i32::MAX.to_le_bytes());
        image[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        add_section(&mut bytes, 20, &image);
        let metadata = Metadata::from_bytes(bytes).unwrap();
        assert_eq!(metadata.image_of_type(i32::MAX as usize), Some(0));
        assert_eq!(metadata.image_of_type(usize::MAX), None);
    }

    #[test]
    fn primitive_reads_and_cursors_fail_on_bad_offsets() {
        assert!(read_u32_at(&[], usize::MAX).is_err());
        assert!(read_u16_at(&[], usize::MAX).is_err());
        assert!(Cursor::new(&[], usize::MAX).u32().is_err());
        assert!(Cursor::new(&[], usize::MAX).u16().is_err());
        assert!(Cursor::new(&[0; 3], 0).u32().is_err());
    }
}
