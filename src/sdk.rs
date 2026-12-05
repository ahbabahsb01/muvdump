//! SDK generation: emits `offsets.cs`, `offsets.hpp` and `schema.json` (plus
//! the full `dump.cs`) into an output folder. Mimics the file set of
//! cs2-dumper style tools, but for this IL2CPP build.

use std::fmt::Write as _;
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::metadata::Metadata;
use crate::types::TypeRegistry;

#[derive(Debug, Default)]
pub struct SdkStats {
    pub con_types: usize,
    pub field_offsets: usize,
    pub methods: usize,
    pub files: Vec<(String, u64)>,
}

pub fn sanitize_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out
        .chars()
        .next()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(true)
    {
        out.insert(0, '_');
    }
    if out.is_empty() {
        out.push('_');
    }
    // Use one spelling in both offset SDKs, including C++ alternative tokens.
    if matches!(
        out.as_str(),
        "abstract"
            | "as"
            | "base"
            | "bool"
            | "break"
            | "byte"
            | "case"
            | "catch"
            | "char"
            | "checked"
            | "class"
            | "const"
            | "continue"
            | "decimal"
            | "default"
            | "delegate"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "event"
            | "explicit"
            | "extern"
            | "false"
            | "finally"
            | "fixed"
            | "float"
            | "for"
            | "foreach"
            | "goto"
            | "if"
            | "implicit"
            | "in"
            | "int"
            | "interface"
            | "internal"
            | "is"
            | "lock"
            | "long"
            | "namespace"
            | "new"
            | "null"
            | "object"
            | "operator"
            | "out"
            | "override"
            | "params"
            | "private"
            | "protected"
            | "public"
            | "readonly"
            | "ref"
            | "return"
            | "sbyte"
            | "sealed"
            | "short"
            | "sizeof"
            | "stackalloc"
            | "static"
            | "string"
            | "struct"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "uint"
            | "ulong"
            | "unchecked"
            | "unsafe"
            | "ushort"
            | "using"
            | "virtual"
            | "void"
            | "volatile"
            | "while"
            | "__arglist"
            | "__makeref"
            | "__reftype"
            | "__refvalue"
            | "alignas"
            | "alignof"
            | "and"
            | "and_eq"
            | "asm"
            | "auto"
            | "bitand"
            | "bitor"
            | "char8_t"
            | "char16_t"
            | "char32_t"
            | "compl"
            | "concept"
            | "consteval"
            | "constexpr"
            | "constinit"
            | "const_cast"
            | "co_await"
            | "co_return"
            | "co_yield"
            | "decltype"
            | "delete"
            | "dynamic_cast"
            | "export"
            | "friend"
            | "inline"
            | "mutable"
            | "noexcept"
            | "not"
            | "not_eq"
            | "nullptr"
            | "or"
            | "or_eq"
            | "register"
            | "reinterpret_cast"
            | "requires"
            | "signed"
            | "static_assert"
            | "static_cast"
            | "template"
            | "thread_local"
            | "typeid"
            | "typename"
            | "union"
            | "unsigned"
            | "wchar_t"
            | "xor"
            | "xor_eq"
    ) {
        out.push('_');
    }
    out
}

pub(crate) fn unique_member_ids(names: &[&str], enclosing: &str) -> Vec<String> {
    let bases: Vec<String> = names.iter().map(|name| sanitize_ident(name)).collect();
    let mut used = std::collections::HashSet::from([enclosing.to_string()]);
    let mut ids = vec![String::new(); names.len()];
    // Keep already-valid metadata names before assigning names that need repair.
    for (i, base) in bases.iter().enumerate() {
        if names[i] == base && used.insert(base.clone()) {
            ids[i] = base.clone();
        }
    }
    for (i, base) in bases.iter().enumerate() {
        if !ids[i].is_empty() {
            continue;
        }
        let mut id = base.clone();
        let mut suffix = 0usize;
        while !used.insert(id.clone()) {
            suffix += 1;
            id = format!("{base}_{suffix}");
        }
        ids[i] = id;
    }
    ids
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

struct TypeRow {
    name: String,
    parent: String,
    is_enum: bool,
    is_value: bool,
}

/// Build per-type metadata reused by each emitter.
fn collect(meta: &Metadata, registry: &TypeRegistry) -> Vec<TypeRow> {
    meta.type_defs
        .iter()
        .enumerate()
        .map(|(i, td)| TypeRow {
            name: meta.type_name(i),
            parent: if td.parent_index >= 0 {
                registry.name_of_index(td.parent_index)
            } else {
                String::new()
            },
            is_enum: td.is_enum(),
            is_value: td.is_value_type(),
        })
        .collect()
}

fn write_file(path: &Path, contents: &str) -> Result<u64, String> {
    write_atomic(path, contents.as_bytes())
}

fn is_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        return meta.file_attributes() & 0x400 != 0;
    }
    #[cfg(not(windows))]
    meta.file_type().is_symlink()
}

pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> Result<u64, String> {
    write_atomic_with(path, |w| {
        w.write_all(contents)
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(contents.len() as u64)
    })
}

pub(crate) fn write_atomic_with<T>(
    path: &Path,
    write: impl FnOnce(&mut BufWriter<std::fs::File>) -> Result<T, String>,
) -> Result<T, String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.is_file() || is_link(&meta) {
            return Err(format!("not a regular output file: {}", path.display()));
        }
    }
    let (temp, file) = loop {
        let temp = parent.join(format!(
            ".muvdump-{}-{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
        {
            Ok(file) => break (temp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", temp.display())),
        }
    };
    let result = (|| {
        let mut writer = BufWriter::new(file);
        let value = write(&mut writer)?;
        writer
            .flush()
            .map_err(|e| format!("flush {}: {e}", temp.display()))?;
        writer
            .get_ref()
            .sync_all()
            .map_err(|e| format!("flush {}: {e}", temp.display()))?;
        drop(writer);
        std::fs::rename(&temp, path).map_err(|e| format!("publish {}: {e}", path.display()))?;
        Ok(value)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result
}

#[derive(Clone, Copy)]
pub(crate) enum OutputKind {
    Extras,
    Cs,
    DummyDll,
}

impl OutputKind {
    fn scope(self) -> &'static str {
        match self {
            Self::Extras => "exports",
            Self::Cs => "cs",
            Self::DummyDll => "dummydll",
        }
    }

    fn accepts(self, name: &str) -> bool {
        match self {
            Self::Extras => matches!(
                name,
                "stringliterals.json"
                    | "addresses.json"
                    | "addresses.h"
                    | "script.json"
                    | "ida.py"
                    | "ghidra.py"
                    | "ghidra_struct.py"
                    | "il2cpp.h"
                    | "hooks.cs"
                    | "hooks.h"
                    | "hooks.json"
            ),
            Self::Cs | Self::DummyDll => {
                let extension = if matches!(self, Self::Cs) {
                    ".cs"
                } else {
                    ".dll"
                };
                name.strip_suffix(extension).is_some_and(|stem| {
                    !stem.is_empty() && stem.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                })
            }
        }
    }
}

/// A bounded ownership ledger, not a transaction or permission to delete a directory.
/// Only unchanged generated leaves listed here may be removed on a later run.
pub(crate) struct GeneratedFiles {
    kind: OutputKind,
    files: std::collections::BTreeMap<String, String>,
}

impl GeneratedFiles {
    fn path(dir: &Path, kind: OutputKind) -> std::path::PathBuf {
        dir.join(format!(".muvdump-{}.json", kind.scope()))
    }

    pub(crate) fn load(dir: &Path, kind: OutputKind) -> Result<Self, String> {
        let mut result = Self {
            kind,
            files: Default::default(),
        };
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if !meta.is_dir() || is_link(&meta) => {
                return Err(format!("not a regular output directory: {}", dir.display()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(result),
            Err(e) => return Err(format!("inspect {}: {e}", dir.display())),
        }
        let path = Self::path(dir, kind);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if !meta.is_file() || is_link(&meta) => {
                return Err(format!("not a regular output manifest: {}", path.display()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(result),
            Err(e) => return Err(format!("inspect {}: {e}", path.display())),
        }
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let invalid = || format!("invalid generated-file manifest: {}", path.display());
        let json = crate::json::parse(&text).map_err(|e| format!("{}: {e}", invalid()))?;
        if json.get("format").and_then(crate::json::Json::as_str) != Some("muvdump-generated-v1")
            || json.get("scope").and_then(crate::json::Json::as_str) != Some(kind.scope())
        {
            return Err(invalid());
        }
        let files = json
            .get("files")
            .and_then(crate::json::Json::as_arr)
            .ok_or_else(invalid)?;
        let mut used = std::collections::HashSet::new();
        for file in files {
            let name = file
                .get("name")
                .and_then(crate::json::Json::as_str)
                .ok_or_else(invalid)?;
            let hash = file
                .get("sha256")
                .and_then(crate::json::Json::as_str)
                .ok_or_else(invalid)?;
            if !kind.accepts(name)
                || !used.insert(name.to_ascii_lowercase())
                || hash.len() != 64
                || !hash
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            {
                return Err(invalid());
            }
            result.files.insert(name.to_string(), hash.to_string());
        }
        Ok(result)
    }

    fn save(&self, dir: &Path) -> Result<(), String> {
        let mut text = format!(
            "{{\"format\":\"muvdump-generated-v1\",\"scope\":\"{}\",\"files\":[",
            self.kind.scope()
        );
        for (i, (name, hash)) in self.files.iter().enumerate() {
            if i != 0 {
                text.push(',');
            }
            let _ = write!(
                text,
                "{{\"name\":{},\"sha256\":\"{hash}\"}}",
                crate::json::quote(name)
            );
        }
        text.push_str("]}\n");
        write_atomic(&Self::path(dir, self.kind), text.as_bytes())?;
        Ok(())
    }

    pub(crate) fn clear(&mut self, dir: &Path) -> Result<(), String> {
        // Check the whole set before deleting anything. Edited files and links are never removed.
        let mut remove = Vec::new();
        for (name, hash) in &self.files {
            let path = dir.join(name);
            match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("inspect {}: {e}", path.display())),
                Ok(meta) => {
                    if !meta.is_file()
                        || is_link(&meta)
                        || crate::hash::sha256_file(&path)? != *hash
                    {
                        return Err(format!("generated output was modified or replaced; preserving {} (use a different output directory)", path.display()));
                    }
                }
            }
            remove.push(path);
        }
        for path in remove {
            std::fs::remove_file(&path).map_err(|e| format!("remove {}: {e}", path.display()))?;
        }
        if !self.files.is_empty() {
            self.files.clear();
            self.save(dir)?;
        }
        Ok(())
    }

    pub(crate) fn record(&mut self, dir: &Path, name: &str) -> Result<(), String> {
        if !self.kind.accepts(name) {
            return Err(format!("invalid generated output name: {name}"));
        }
        let path = dir.join(name);
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("inspect {}: {e}", path.display()))?;
        if !meta.is_file() || is_link(&meta) {
            return Err(format!("not a regular generated file: {}", path.display()));
        }
        self.files
            .insert(name.to_string(), crate::hash::sha256_file(&path)?);
        self.save(dir)
    }
}

pub(crate) fn record_extra(path: &Path) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("invalid export path")?;
    // Public single-file exporters also accept arbitrary caller-chosen filenames.
    if OutputKind::Extras.accepts(name) {
        GeneratedFiles::load(dir, OutputKind::Extras)?.record(dir, name)?;
    }
    Ok(())
}

pub fn invalidate_build_info(out_dir: &Path) -> Result<(), String> {
    let path = out_dir.join("build.json");
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove {}: {e}", path.display())),
    }
}

/// Publish only after all requested outputs, including optional extras, succeeded.
pub fn write_build_info(
    out_dir: &Path,
    build: &crate::buildinfo::BuildInfo,
) -> Result<u64, String> {
    invalidate_build_info(out_dir)?;
    write_atomic(&out_dir.join("build.json"), build.to_json().as_bytes())
}

/// Stable, collision-free identifiers for every type that has at least one
/// instance-field offset. `None` for types without offsets, or when running
/// without the binary. Nested types are disambiguated by their declaring
/// chain, and any remaining collision gets a TypeDefIndex suffix.
fn unique_type_ids(meta: &Metadata, registry: &TypeRegistry) -> Vec<Option<String>> {
    let mut ids: Vec<Option<String>> = vec![None; meta.type_defs.len()];
    let mut bases = vec![None; meta.type_defs.len()];
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (ti, td) in meta.type_defs.iter().enumerate() {
        if td.field_count == 0 {
            continue;
        }
        if !(0..td.field_count as usize).any(|k| registry.field_offset(ti, k).is_some()) {
            continue;
        }
        let name = registry.qualified_name(ti);
        let base = sanitize_ident(&name);
        if name == base && used.insert(base.clone()) {
            ids[ti] = Some(base.clone());
        }
        bases[ti] = Some(base);
    }
    for (ti, base) in bases.into_iter().enumerate() {
        let Some(base) = base else { continue };
        if ids[ti].is_some() {
            continue;
        }
        let mut id = base.clone();
        let mut n = 0u32;
        while used.contains(&id) {
            n += 1;
            id = format!("{base}__{ti}_{n}");
        }
        used.insert(id.clone());
        ids[ti] = Some(id);
    }
    ids
}

pub fn write_offsets_cs(
    meta: &Metadata,
    registry: &TypeRegistry,
    path: &Path,
) -> Result<(usize, usize), String> {
    let mut out = String::with_capacity(8 << 20);
    let _ = writeln!(out, "// <auto-generated>");
    let _ = writeln!(
        out,
        "// muvdump SDK - field offsets (metadata v{})",
        meta.version
    );
    let _ = writeln!(
        out,
        "// types with instance fields: generated from fieldOffsets table"
    );
    if let Some(regs) = registry.regs {
        let _ = writeln!(
            out,
            "// CodeRegistration {:#x}  MetadataRegistration {:#x}",
            regs.code_registration_va, regs.metadata_registration_va
        );
    }
    let _ = writeln!(out, "// </auto-generated>");
    out.push_str("namespace MuvSdk.Offsets\n{\n");

    let ids = unique_type_ids(meta, registry);
    let mut type_count = 0usize;
    let mut field_count = 0usize;
    for (ti, td) in meta.type_defs.iter().enumerate() {
        let Some(id) = ids[ti].as_ref() else {
            continue;
        };
        let mut fields: Vec<(String, u32)> = Vec::new();
        for k in 0..td.field_count as usize {
            if let Some(off) = registry.field_offset(ti, k) {
                let field_index = (td.field_start as usize) + k;
                fields.push((meta.field_name(field_index).to_string(), off));
            }
        }
        if fields.is_empty() {
            continue;
        }
        type_count += 1;
        field_count += fields.len();
        let _ = writeln!(out, "    public static class {id}");
        out.push_str("    {\n");
        let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
        let members = unique_member_ids(&names, id);
        for ((_, off), member) in fields.into_iter().zip(members) {
            let _ = writeln!(out, "        public const int {} = 0x{:X};", member, off);
        }
        out.push_str("    }\n");
    }
    out.push_str("}\n");
    write_file(path, &out)?;
    Ok((type_count, field_count))
}

pub fn write_offsets_hpp(
    meta: &Metadata,
    registry: &TypeRegistry,
    path: &Path,
) -> Result<(usize, usize), String> {
    let mut out = String::with_capacity(8 << 20);
    out.push_str("// <auto-generated> muvdump SDK - field offsets\n");
    out.push_str("#pragma once\n#include <cstddef>\n\n");
    out.push_str("namespace muvsdk\n{\nnamespace offsets\n{\n");
    let ids = unique_type_ids(meta, registry);
    let mut type_count = 0usize;
    let mut field_count = 0usize;
    for (ti, td) in meta.type_defs.iter().enumerate() {
        let Some(id) = ids[ti].as_ref() else {
            continue;
        };
        let mut fields: Vec<(String, u32)> = Vec::new();
        for k in 0..td.field_count as usize {
            if let Some(off) = registry.field_offset(ti, k) {
                let field_index = (td.field_start as usize) + k;
                fields.push((meta.field_name(field_index).to_string(), off));
            }
        }
        if fields.is_empty() {
            continue;
        }
        type_count += 1;
        field_count += fields.len();
        let _ = writeln!(out, "    namespace {id} {{");
        let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
        let members = unique_member_ids(&names, id);
        for ((_, off), member) in fields.into_iter().zip(members) {
            let _ = writeln!(
                out,
                "        constexpr std::ptrdiff_t {} = 0x{:X};",
                member, off
            );
        }
        out.push_str("    }\n");
    }
    out.push_str("}\n}\n");
    write_file(path, &out)?;
    Ok((type_count, field_count))
}

fn write_schema_json(
    meta: &Metadata,
    registry: &TypeRegistry,
    rows: &[TypeRow],
    path: &Path,
) -> Result<(usize, usize), String> {
    let method_total = write_atomic_with(path, |mut w| {
        let g = |w: &mut BufWriter<std::fs::File>, s: &str| -> Result<(), String> {
            w.write_all(s.as_bytes()).map_err(|e| e.to_string())
        };

        let mut buf = String::new();
        buf.push_str("{\n");
        let _ = writeln!(buf, "  \"generator\": \"muvdump\",");
        let _ = writeln!(buf, "  \"metadataVersion\": {},", meta.version);
        let _ = writeln!(buf, "  \"images\": {},", meta.image_defs.len());
        let _ = writeln!(buf, "  \"typeDefinitions\": {},", meta.type_defs.len());
        let _ = writeln!(buf, "  \"methods\": {},", meta.method_defs.len());
        if let Some(regs) = registry.regs {
            let _ = writeln!(
                buf,
                "  \"codeRegistration\": {}, \"metadataRegistration\": {},",
                regs.code_registration_va, regs.metadata_registration_va
            );
        }
        buf.push_str("  \"classes\": [\n");

        let mut method_total = 0usize;
        let mut first_class = true;
        for (ti, td) in meta.type_defs.iter().enumerate() {
            if !first_class {
                buf.push_str(",\n");
            }
            first_class = false;
            let image = meta
                .image_of_type(ti)
                .map(|i| meta.image_name(i).to_string())
                .unwrap_or_default();

            buf.push_str("    {");
            let _ = write!(
                buf,
                "\"name\":\"{}\",\"fullName\":\"{}\",\"image\":\"{}\",\"kind\":\"{}\"",
                json_escape(&rows[ti].name),
                json_escape(&registry.qualified_name(ti)),
                json_escape(&image),
                if rows[ti].is_enum {
                    "enum"
                } else if rows[ti].is_value {
                    "struct"
                } else {
                    "class"
                }
            );
            if !rows[ti].parent.is_empty() {
                let _ = write!(buf, ",\"parent\":\"{}\"", json_escape(&rows[ti].parent));
            }

            // fields
            buf.push_str(",\"fields\":[");
            let mut first = true;
            for k in 0..td.field_count as usize {
                let field_index = (td.field_start as usize) + k;
                let fname = meta.field_name(field_index).to_string();
                let ftype = registry.name_of_index(meta.field_defs[field_index].type_index);
                let off = registry.field_offset(ti, k);
                let attrs = registry
                    .type_at(meta.field_defs[field_index].type_index)
                    .map(|t| t.attrs)
                    .unwrap_or(0);
                let is_static = attrs & 0x10 != 0;
                if !first {
                    buf.push(',');
                }
                first = false;
                let _ = write!(
                    buf,
                    "{{\"name\":\"{}\",\"type\":\"{}\"",
                    json_escape(&fname),
                    json_escape(&ftype)
                );
                if is_static {
                    buf.push_str(",\"static\":true");
                } else if let Some(o) = off {
                    let _ = write!(buf, ",\"offset\":{o}");
                }
                if attrs & 0x40 != 0 {
                    buf.push_str(",\"const\":true");
                }
                buf.push('}');
            }
            buf.push(']');

            // methods
            buf.push_str(",\"methods\":[");
            let mut first = true;
            for m in td.method_start..td.method_start + td.method_count as i32 {
                let Some(md) = meta.method_defs.get(m as usize) else {
                    continue;
                };
                let mname = meta.string(md.name_index).to_string();
                let ret = registry.name_of_index(md.return_type);
                let generic_arity = meta
                    .generic_containers
                    .get(md.generic_container_index as usize)
                    .map(|gc| gc.type_argc.max(0))
                    .unwrap_or(0);
                let rva = meta
                    .image_of_type(ti)
                    .and_then(|img| {
                        registry
                            .regs
                            .and_then(|r| r.method_pointer_for_token(img, md.token))
                    })
                    .and_then(|p| registry.regs.and_then(|r| r.pe.va_to_rva(p)));
                if !first {
                    buf.push(',');
                }
                first = false;
                let _ = write!(
                buf,
                "{{\"name\":\"{}\",\"return\":\"{}\",\"returnByRef\":{},\"genericArity\":{generic_arity}",
                json_escape(&mname),
                json_escape(&ret),
                registry.type_at(md.return_type).map(|t| t.byref).unwrap_or(false)
            );
                if let Some(rva) = rva {
                    let _ = write!(buf, ",\"rva\":{rva}");
                }
                if md.slot != u16::MAX {
                    let _ = write!(buf, ",\"slot\":{}", md.slot);
                }
                buf.push_str(",\"params\":[");
                for j in 0..md.parameter_count as i32 {
                    let Some(pd) = meta.parameter_defs.get((md.parameter_start + j) as usize)
                    else {
                        continue;
                    };
                    if j > 0 {
                        buf.push(',');
                    }
                    let _ = write!(
                        buf,
                        "{{\"name\":\"{}\",\"type\":\"{}\",\"byRef\":{}}}",
                        json_escape(meta.string(pd.name_index)),
                        json_escape(&registry.name_of_index(pd.type_index)),
                        registry
                            .type_at(pd.type_index)
                            .map(|t| t.byref)
                            .unwrap_or(false)
                    );
                }
                buf.push_str("]}");
                method_total += 1;
            }
            buf.push(']');

            buf.push('}');
            if buf.len() > (1 << 16) {
                g(&mut w, &buf)?;
                buf.clear();
            }
        }
        buf.push_str("\n  ]\n}\n");
        g(&mut w, &buf)?;
        Ok(method_total)
    })?;
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    Ok((method_total, size as usize))
}

pub fn write_schema_json_only(
    meta: &Metadata,
    registry: &TypeRegistry,
    path: &Path,
) -> Result<(), String> {
    let rows = collect(meta, registry);
    write_schema_json(meta, registry, &rows, path)?;
    Ok(())
}

pub fn write_sdk(
    meta: &Metadata,
    registry: &TypeRegistry,
    out_dir: &Path,
    build: Option<&crate::buildinfo::BuildInfo>,
) -> Result<SdkStats, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| format!("create {}: {e}", out_dir.display()))?;
    invalidate_build_info(out_dir)?;
    for (dir, kind) in [
        (out_dir.to_path_buf(), OutputKind::Extras),
        (out_dir.join("cs"), OutputKind::Cs),
        (out_dir.join("re"), OutputKind::Extras),
        (out_dir.join("hooks"), OutputKind::Extras),
    ] {
        GeneratedFiles::load(&dir, kind)?.clear(&dir)?;
    }
    let rows = collect(meta, registry);
    let mut stats = SdkStats::default();

    let cs = out_dir.join("offsets.cs");
    let (tc, fc) = write_offsets_cs(meta, registry, &cs)?;
    stats.con_types = tc;
    stats.field_offsets = fc;
    stats.files.push((
        "offsets.cs".into(),
        std::fs::metadata(&cs).map(|m| m.len()).unwrap_or(0),
    ));

    let hpp = out_dir.join("offsets.hpp");
    let _ = write_offsets_hpp(meta, registry, &hpp)?;
    stats.files.push((
        "offsets.hpp".into(),
        std::fs::metadata(&hpp).map(|m| m.len()).unwrap_or(0),
    ));

    let json = out_dir.join("schema.json");
    let (methods, _) = write_schema_json(meta, registry, &rows, &json)?;
    stats.methods = methods;
    stats.files.push((
        "schema.json".into(),
        std::fs::metadata(&json).map(|m| m.len()).unwrap_or(0),
    ));

    let dump = out_dir.join("dump.cs");
    crate::output::dump_cs(meta, registry, &dump)?;
    stats.files.push((
        "dump.cs".into(),
        std::fs::metadata(&dump).map(|m| m.len()).unwrap_or(0),
    ));

    if let Some(b) = build {
        stats
            .files
            .push(("build.json".into(), write_build_info(out_dir, b)?));
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "muvdump-sdk-audit-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn empty_metadata() -> Metadata {
        let mut bytes = vec![0; 256];
        bytes[..4].copy_from_slice(&crate::metadata::MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&31i32.to_le_bytes());
        Metadata::from_bytes(bytes).unwrap()
    }

    fn build_info() -> crate::buildinfo::BuildInfo {
        crate::buildinfo::BuildInfo {
            build_id: "synthetic".into(),
            metadata_sha256: "0".repeat(64),
            metadata_bytes: 256,
            metadata_version: 31,
            binary_sha256: "1".repeat(64),
            binary_bytes: 0,
            pe_timestamp: 0,
            images: 0,
            type_definitions: 0,
            methods: 0,
            code_registration: 0,
            metadata_registration: 0,
            meta_path: "metadata.dat".into(),
            asm_path: "GameAssembly.dll".into(),
        }
    }

    #[test]
    fn atomic_outputs_preserve_previous_bytes_and_remove_failed_temps() {
        let temp = TempDir::new();
        let path = temp.0.join("result.json");
        std::fs::write(&path, "previous").unwrap();
        let failed: Result<(), String> = write_atomic_with(&path, |w| {
            w.write_all(b"partial new data").unwrap();
            Err("synthetic write failure".into())
        });
        assert!(failed.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "previous");
        assert_eq!(std::fs::read_dir(&temp.0).unwrap().count(), 1);
        let blocked = temp.0.join("blocked.json");
        assert!(write_atomic_with(&blocked, |w| {
            w.write_all(b"complete data").unwrap();
            std::fs::create_dir(&blocked).unwrap();
            Ok(())
        })
        .is_err());
        assert!(blocked.is_dir());
        assert_eq!(std::fs::read_dir(&temp.0).unwrap().count(), 2);
        write_atomic(&path, b"replacement").unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "replacement");
    }

    #[test]
    fn completion_is_deferred_until_extras_succeed() {
        let temp = TempDir::new();
        let meta = empty_metadata();
        let registry = TypeRegistry::build(&meta, None);
        let build = build_info();
        write_build_info(&temp.0, &build).unwrap();
        let stats = write_sdk(&meta, &registry, &temp.0, None).unwrap();
        assert!(!stats.files.iter().any(|(name, _)| name == "build.json"));
        assert!(!temp.0.join("build.json").exists());
        std::fs::create_dir(temp.0.join("ida.py")).unwrap();
        assert!(crate::export::write_ida_py(&temp.0.join("ida.py")).is_err());
        assert!(!temp.0.join("build.json").exists());
        std::fs::remove_dir(temp.0.join("ida.py")).unwrap();
        crate::export::write_ida_py(&temp.0.join("ida.py")).unwrap();
        let bytes = write_build_info(&temp.0, &build).unwrap();
        let marker = std::fs::read_to_string(temp.0.join("build.json")).unwrap();
        assert_eq!(bytes, marker.len() as u64);
        assert_eq!(
            crate::json::parse(&marker)
                .unwrap()
                .get("buildId")
                .unwrap()
                .as_str(),
            Some("synthetic")
        );
        invalidate_build_info(&temp.0).unwrap();
        invalidate_build_info(&temp.0).unwrap();
        std::fs::create_dir(temp.0.join("build.json")).unwrap();
        assert!(write_build_info(&temp.0, &build).is_err());
        assert!(temp.0.join("build.json").is_dir());
        assert!(!std::fs::read_dir(&temp.0).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));
    }

    #[test]
    fn core_rerun_clears_only_hash_owned_full_exports() {
        let temp = TempDir::new();
        let meta = empty_metadata();
        let registry = TypeRegistry::build(&meta, None);
        write_sdk(&meta, &registry, &temp.0, Some(&build_info())).unwrap();
        crate::export::write_string_literals(&meta, &temp.0.join("stringliterals.json")).unwrap();
        std::fs::create_dir(temp.0.join("re")).unwrap();
        crate::export::write_ida_py(&temp.0.join("re/ida.py")).unwrap();
        for (dir, kind, name) in [
            (temp.0.join("cs"), OutputKind::Cs, "Removed.cs"),
            (temp.0.join("hooks"), OutputKind::Extras, "hooks.cs"),
        ] {
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join(name), "generated").unwrap();
            GeneratedFiles::load(&dir, kind)
                .unwrap()
                .record(&dir, name)
                .unwrap();
        }
        for name in ["notes.txt", "re/manual.py", "cs/User.cs", "hooks/User.cs"] {
            std::fs::write(temp.0.join(name), "user data").unwrap();
        }
        write_sdk(&meta, &registry, &temp.0, None).unwrap();
        for name in [
            "build.json",
            "stringliterals.json",
            "re/ida.py",
            "cs/Removed.cs",
            "hooks/hooks.cs",
        ] {
            assert!(!temp.0.join(name).exists(), "stale {name}");
        }
        for name in ["notes.txt", "re/manual.py", "cs/User.cs", "hooks/User.cs"] {
            assert_eq!(
                std::fs::read_to_string(temp.0.join(name)).unwrap(),
                "user data"
            );
        }
        crate::export::write_ida_py(&temp.0.join("ida.py")).unwrap();
        crate::export::write_ghidra_py(&temp.0.join("ghidra.py")).unwrap();
        std::fs::write(temp.0.join("ida.py"), "user edited output").unwrap();
        write_build_info(&temp.0, &build_info()).unwrap();
        let error = write_sdk(&meta, &registry, &temp.0, Some(&build_info())).unwrap_err();
        assert!(error.contains("preserving"));
        assert!(!temp.0.join("build.json").exists());
        assert_eq!(
            std::fs::read_to_string(temp.0.join("ida.py")).unwrap(),
            "user edited output"
        );
        assert!(temp.0.join("ghidra.py").exists());
    }

    #[test]
    fn ownership_manifests_reject_paths_wrong_scopes_and_case_duplicates() {
        let temp = TempDir::new();
        std::fs::write(temp.0.join("User.cs"), "user data").unwrap();
        let hash = crate::hash::sha256_hex(b"user data");
        let path = GeneratedFiles::path(&temp.0, OutputKind::Cs);
        for name in [
            "../User.cs",
            "sub/User.cs",
            "sub\\User.cs",
            "C:User.cs",
            "User.dll",
            "",
        ] {
            let json = format!("{{\"format\":\"muvdump-generated-v1\",\"scope\":\"cs\",\"files\":[{{\"name\":{},\"sha256\":\"{hash}\"}}]}}", crate::json::quote(name));
            std::fs::write(&path, json).unwrap();
            assert!(
                GeneratedFiles::load(&temp.0, OutputKind::Cs).is_err(),
                "accepted {name}"
            );
        }
        for json in [
            format!("{{\"format\":\"muvdump-generated-v1\",\"scope\":\"cs\",\"files\":[{{\"name\":\"User.cs\",\"sha256\":\"{hash}\"}},{{\"name\":\"user.cs\",\"sha256\":\"{hash}\"}}]}}"),
            "{\"format\":\"muvdump-generated-v1\",\"scope\":\"dummydll\",\"files\":[]}".into(),
            "{\"format\":\"muvdump-generated-v1\",\"scope\":\"cs\",\"files\":[{\"name\":\"User.cs\",\"sha256\":\"bad\"}]}".into(),
        ] {
            std::fs::write(&path, json).unwrap();
            assert!(GeneratedFiles::load(&temp.0, OutputKind::Cs).is_err());
        }
        assert_eq!(
            std::fs::read_to_string(temp.0.join("User.cs")).unwrap(),
            "user data"
        );
    }

    #[test]
    fn identifiers_escape_keywords_in_both_languages() {
        for word in [
            "ref", "event", "class", "template", "unsigned", "and", "co_await",
        ] {
            assert_eq!(sanitize_ident(word), format!("{word}_"));
        }
        for name in ["CurrentHp", "field_2", "Ref", "template_", "_value"] {
            assert_eq!(sanitize_ident(name), name);
        }
        assert_eq!(sanitize_ident(""), "_");
        assert_eq!(sanitize_ident("1-a"), "_1_a");
    }

    #[test]
    fn members_preserve_valid_names_and_avoid_enclosing_type() {
        let names = [
            "a-b", "a_b", "a_b_1", "Holder", "Holder_1", "ref", "ref_", "a_b",
        ];
        let expected = [
            "a_b_2", "a_b", "a_b_1", "Holder_2", "Holder_1", "ref__1", "ref_", "a_b_3",
        ];
        assert_eq!(unique_member_ids(&names, "Holder"), expected);
        assert_eq!(unique_member_ids(&names, "Holder"), expected);
        assert_eq!(
            unique_member_ids(&["class_"], &sanitize_ident("class")),
            ["class__1"]
        );
    }

    #[test]
    fn sdk_exports_preserve_names_and_method_identity() {
        use crate::metadata::{FieldDef, GenericContainer, MethodDef, ParameterDef, TypeDef};
        use crate::pe::{PeImage, Section};
        use crate::registrations::Registrations;
        use crate::types::{Il2CppType, TypeKind};
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "muvdump-offsets-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        std::fs::create_dir_all(&path).unwrap();
        let _cleanup = Cleanup(path.clone());

        let mut bytes = vec![0; 256];
        bytes[..4].copy_from_slice(&crate::metadata::MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&31i32.to_le_bytes());
        for pair in 0..31 {
            bytes[8 + pair * 8..12 + pair * 8].copy_from_slice(&256u32.to_le_bytes());
        }
        let mut meta = Metadata::from_bytes(bytes).unwrap();
        let mut add_string = |name: &str| {
            let index = (meta.bytes.len() - 256) as u32;
            meta.bytes.extend_from_slice(name.as_bytes());
            meta.bytes.push(0);
            index
        };
        let type_names: Vec<u32> = ["Holder", "class", "class_", "a-b", "a_b"]
            .iter()
            .map(|name| add_string(name))
            .collect();
        let namespace = add_string("");
        let names = ["ref", "event", "template", "a-b", "a_b", "Holder", "normal"];
        let field_names: Vec<u32> = names.iter().map(|name| add_string(name)).collect();
        meta.header.string.size = (meta.bytes.len() - 256) as u32;
        meta.type_defs = type_names
            .into_iter()
            .map(|name_index| TypeDef {
                name_index,
                namespace_index: namespace,
                byval_type_index: -1,
                declaring_type_index: -1,
                parent_index: -1,
                element_type_index: -1,
                generic_container_index: -1,
                flags: 0,
                field_start: 0,
                method_start: 0,
                event_start: 0,
                property_start: 0,
                nested_types_start: 0,
                interfaces_start: 0,
                vtable_start: 0,
                interface_offsets_start: 0,
                method_count: 0,
                property_count: 0,
                field_count: names.len() as u16,
                event_count: 0,
                nested_type_count: 0,
                vtable_count: 0,
                interfaces_count: 0,
                interface_offsets_count: 0,
                bitfield: 0,
                token: 0,
            })
            .collect();
        meta.field_defs = field_names
            .into_iter()
            .map(|name_index| FieldDef {
                name_index,
                type_index: -1,
                token: 0,
            })
            .collect();
        let offsets: Vec<u8> = (0..names.len())
            .flat_map(|i| (16 + i as u32 * 4).to_le_bytes())
            .collect();
        let regs = Registrations {
            pe: PeImage {
                image_base: 0x100000,
                sections: vec![Section {
                    name: ".data".into(),
                    virtual_address: 0x1000,
                    virtual_size: offsets.len() as u32,
                    raw_pointer: 0,
                    raw_size: offsets.len() as u32,
                    characteristics: 0x40000000,
                }],
                bytes: offsets,
            },
            code_registration_va: 0,
            metadata_registration_va: 0,
            generic_method_pointers: vec![],
            method_pointers: vec![],
            types: vec![],
            types_va: vec![],
            field_offsets: vec![0x101000; meta.type_defs.len()],
            type_definition_sizes: vec![],
            generic_insts: vec![],
            module_method_counts: vec![],
        };
        let registry = TypeRegistry::build(&meta, Some(&regs));
        assert_eq!(
            write_offsets_cs(&meta, &registry, &path.join("offsets.cs")).unwrap(),
            (5, 35)
        );
        assert_eq!(
            write_offsets_hpp(&meta, &registry, &path.join("offsets.hpp")).unwrap(),
            (5, 35)
        );
        let cs = std::fs::read_to_string(path.join("offsets.cs")).unwrap();
        let cpp = std::fs::read_to_string(path.join("offsets.hpp")).unwrap();
        assert!(cs.lines().any(|line| line == "// </auto-generated>"));
        assert!(!cs.lines().any(|line| line == "</auto-generated>"));
        for ty in ["Holder", "class___1_1", "class_", "a_b__3_1", "a_b"] {
            assert!(cs.contains(&format!("public static class {ty}\n")));
            assert!(cpp.contains(&format!("namespace {ty} {{\n")));
        }
        for (i, member) in [
            "ref_",
            "event_",
            "template_",
            "a_b_1",
            "a_b",
            "Holder_1",
            "normal",
        ]
        .iter()
        .enumerate()
        {
            assert!(cs.contains(&format!("public const int {member} = 0x{:X};", 16 + i * 4)));
            assert!(cpp.contains(&format!(
                "constexpr std::ptrdiff_t {member} = 0x{:X};",
                16 + i * 4
            )));
        }

        meta.type_defs[0].method_count = 2;
        meta.generic_containers.push(GenericContainer {
            owner_index: 0,
            type_argc: 2,
            is_method: 1,
            generic_parameter_start: 0,
        });
        let method = MethodDef {
            name_index: meta.field_defs[6].name_index,
            declaring_type: 0,
            return_type: 0,
            return_parameter_token: 0,
            parameter_start: 0,
            generic_container_index: 0,
            token: 0,
            flags: 0,
            iflags: 0,
            slot: u16::MAX,
            parameter_count: 2,
        };
        meta.method_defs = vec![
            method,
            MethodDef {
                generic_container_index: -1,
                parameter_count: 0,
                ..method
            },
        ];
        meta.parameter_defs = (0..2)
            .map(|i| ParameterDef {
                name_index: meta.field_defs[i].name_index,
                token: 0,
                type_index: i as i32,
            })
            .collect();
        let registry = TypeRegistry {
            meta: &meta,
            regs: None,
            types: vec![
                Some(Il2CppType::from_raw(
                    0,
                    (TypeKind::I4 as u32) << 16 | 1 << 29,
                )),
                Some(Il2CppType::from_raw(0, (TypeKind::I4 as u32) << 16)),
            ],
        };
        let schema = path.join("schema.json");
        write_schema_json_only(&meta, &registry, &schema).unwrap();
        let json = crate::json::parse(&std::fs::read_to_string(schema).unwrap()).unwrap();
        let classes = json.get("classes").unwrap().as_arr().unwrap();
        let methods = classes[0].get("methods").unwrap().as_arr().unwrap();
        assert_eq!(methods[0].get("genericArity").unwrap().as_i64(), Some(2));
        assert_eq!(methods[1].get("genericArity").unwrap().as_i64(), Some(0));
        assert!(matches!(
            methods[0].get("returnByRef"),
            Some(crate::json::Json::Bool(true))
        ));
        let params = methods[0].get("params").unwrap().as_arr().unwrap();
        assert!(matches!(
            params[0].get("byRef"),
            Some(crate::json::Json::Bool(true))
        ));
        assert!(matches!(
            params[1].get("byRef"),
            Some(crate::json::Json::Bool(false))
        ));

        let failed = path.join("failed");
        std::fs::create_dir_all(failed.join("offsets.cs")).unwrap();
        std::fs::write(failed.join("build.json"), "previous build").unwrap();
        assert!(write_sdk(&meta, &registry, &failed, None).is_err());
        assert!(!failed.join("build.json").exists());
        let invalid_marker = path.join("invalid-marker");
        std::fs::create_dir_all(invalid_marker.join("build.json")).unwrap();
        assert!(write_sdk(&meta, &registry, &invalid_marker, None).is_err());
        assert!(!invalid_marker.join("offsets.cs").exists());
    }
}
