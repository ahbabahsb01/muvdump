//! dump.cs-style text output, search and summary.

use std::fmt::Write as _;
use std::path::Path;

use crate::metadata::Metadata;
use crate::types::TypeRegistry;

const TYPE_ATTRIBUTE_VISIBILITY_MASK: u32 = 0x7;
const TYPE_ATTRIBUTE_PUBLIC: u32 = 0x1;
const TYPE_ATTRIBUTE_NESTED_PUBLIC: u32 = 0x2;
const TYPE_ATTRIBUTE_NESTED_PRIVATE: u32 = 0x3;
const TYPE_ATTRIBUTE_NESTED_FAMILY: u32 = 0x4;
const TYPE_ATTRIBUTE_NESTED_FAM_OR_ASSEM: u32 = 0x7;

const METHOD_ATTRIBUTE_MEMBER_ACCESS_MASK: u16 = 0x7;
const METHOD_ATTRIBUTE_PRIVATE: u16 = 0x1;
const METHOD_ATTRIBUTE_FAM_AND_ASSEM: u16 = 0x2;
const METHOD_ATTRIBUTE_ASSEM: u16 = 0x3;
const METHOD_ATTRIBUTE_FAMILY: u16 = 0x4;
const METHOD_ATTRIBUTE_FAM_OR_ASSEM: u16 = 0x5;
const METHOD_ATTRIBUTE_PUBLIC: u16 = 0x6;
const METHOD_ATTRIBUTE_STATIC: u16 = 0x10;
const METHOD_ATTRIBUTE_FINAL: u16 = 0x20;
const METHOD_ATTRIBUTE_VIRTUAL: u16 = 0x40;
const METHOD_ATTRIBUTE_ABSTRACT: u16 = 0x400;
const METHOD_ATTRIBUTE_VTABLE_LAYOUT_MASK: u16 = 0x100;
const METHOD_ATTRIBUTE_NEW_SLOT: u16 = 0x100;
const METHOD_ATTRIBUTE_PINVOKE_IMPL: u16 = 0x2000;

const FIELD_ATTRIBUTE_FIELD_ACCESS_MASK: u32 = 0x7;
const FIELD_ATTRIBUTE_PRIVATE: u32 = 0x1;
const FIELD_ATTRIBUTE_FAM_AND_ASSEM: u32 = 0x2;
const FIELD_ATTRIBUTE_ASSEMBLY: u32 = 0x3;
const FIELD_ATTRIBUTE_FAMILY: u32 = 0x4;
const FIELD_ATTRIBUTE_FAM_OR_ASSEM: u32 = 0x5;
const FIELD_ATTRIBUTE_PUBLIC: u32 = 0x6;
const FIELD_ATTRIBUTE_STATIC: u32 = 0x10;
const FIELD_ATTRIBUTE_LITERAL: u32 = 0x40;

const PARAM_ATTRIBUTE_IN: u32 = 0x1;
const PARAM_ATTRIBUTE_OUT: u32 = 0x2;

fn type_visibility(flags: u32) -> &'static str {
    match flags & TYPE_ATTRIBUTE_VISIBILITY_MASK {
        TYPE_ATTRIBUTE_PUBLIC | TYPE_ATTRIBUTE_NESTED_PUBLIC => "public ",
        TYPE_ATTRIBUTE_NESTED_PRIVATE => "private ",
        TYPE_ATTRIBUTE_NESTED_FAMILY => "protected ",
        TYPE_ATTRIBUTE_NESTED_FAM_OR_ASSEM => "protected internal ",
        _ => "internal ",
    }
}

fn method_modifiers(flags: u16) -> String {
    let mut s = String::new();
    match flags & METHOD_ATTRIBUTE_MEMBER_ACCESS_MASK {
        METHOD_ATTRIBUTE_PRIVATE => s.push_str("private "),
        METHOD_ATTRIBUTE_PUBLIC => s.push_str("public "),
        METHOD_ATTRIBUTE_FAMILY => s.push_str("protected "),
        METHOD_ATTRIBUTE_ASSEM | METHOD_ATTRIBUTE_FAM_AND_ASSEM => s.push_str("internal "),
        METHOD_ATTRIBUTE_FAM_OR_ASSEM => s.push_str("protected internal "),
        _ => {}
    }
    if flags & METHOD_ATTRIBUTE_STATIC != 0 {
        s.push_str("static ");
    }
    if flags & METHOD_ATTRIBUTE_ABSTRACT != 0 {
        s.push_str("abstract ");
        if flags & METHOD_ATTRIBUTE_VTABLE_LAYOUT_MASK == 0 {
            s.push_str("virtual ");
        }
    } else if flags & METHOD_ATTRIBUTE_FINAL != 0 {
        if flags & METHOD_ATTRIBUTE_VTABLE_LAYOUT_MASK == METHOD_ATTRIBUTE_NEW_SLOT {
            s.push_str("sealed override ");
        }
    } else if flags & METHOD_ATTRIBUTE_VIRTUAL != 0 {
        if flags & METHOD_ATTRIBUTE_VTABLE_LAYOUT_MASK == METHOD_ATTRIBUTE_NEW_SLOT {
            s.push_str("virtual ");
        } else {
            s.push_str("override ");
        }
    }
    if flags & METHOD_ATTRIBUTE_PINVOKE_IMPL != 0 {
        s.push_str("extern ");
    }
    s
}

fn field_modifiers(attrs: u32) -> String {
    let mut s = String::new();
    match attrs & FIELD_ATTRIBUTE_FIELD_ACCESS_MASK {
        FIELD_ATTRIBUTE_PRIVATE => s.push_str("private "),
        FIELD_ATTRIBUTE_PUBLIC => s.push_str("public "),
        FIELD_ATTRIBUTE_FAMILY => s.push_str("protected "),
        FIELD_ATTRIBUTE_ASSEMBLY | FIELD_ATTRIBUTE_FAM_AND_ASSEM => s.push_str("internal "),
        FIELD_ATTRIBUTE_FAM_OR_ASSEM => s.push_str("protected internal "),
        _ => {}
    }
    if attrs & FIELD_ATTRIBUTE_LITERAL != 0 {
        s.push_str("const ");
    } else if attrs & FIELD_ATTRIBUTE_STATIC != 0 {
        s.push_str("static ");
    }
    s
}

pub fn dump_cs(meta: &Metadata, registry: &TypeRegistry, path: &Path) -> Result<(), String> {
    let mut out = String::with_capacity(64 << 20);
    for (i, image) in meta.image_defs.iter().enumerate() {
        let _ = writeln!(
            out,
            "// Image {}: {} - {}",
            i,
            meta.string(image.name_index),
            image.type_start
        );
    }
    for image in &meta.image_defs {
        let type_end = image.type_start + image.type_count as i32;
        for type_index in image.type_start..type_end {
            let Some(td) = meta.type_defs.get(type_index as usize) else {
                continue;
            };
            let mut extends: Vec<String> = Vec::new();
            if td.parent_index >= 0 {
                if let Some(parent) = registry.type_at(td.parent_index) {
                    let parent_name = registry.render(&parent, 0);
                    if !td.is_value_type() && !td.is_enum() && parent_name != "object" {
                        extends.push(parent_name);
                    }
                }
            }
            for i in 0..td.interfaces_count as i32 {
                if let Some(interface_type_index) = meta
                    .interface_indices
                    .get((td.interfaces_start + i) as usize)
                {
                    extends.push(registry.name_of_index(*interface_type_index));
                }
            }

            let _ = write!(out, "\n// Namespace: {}\n", meta.string(td.namespace_index));
            out.push_str(type_visibility(td.flags));
            if td.flags & 0x80 != 0 && td.flags & 0x100 != 0 {
                out.push_str("static ");
            } else if td.flags & 0x80 != 0 && td.flags & 0x20 == 0 {
                out.push_str("abstract ");
            } else if !td.is_value_type() && !td.is_enum() && td.flags & 0x100 != 0 {
                out.push_str("sealed ");
            }
            if td.flags & 0x20 != 0 {
                out.push_str("interface ");
            } else if td.is_enum() {
                out.push_str("enum ");
            } else if td.is_value_type() {
                out.push_str("struct ");
            } else {
                out.push_str("class ");
            }
            out.push_str(meta.type_short_name(type_index as usize));
            if !extends.is_empty() {
                let _ = write!(out, " : {}", extends.join(", "));
            }
            let _ = writeln!(out, " // TypeDefIndex: {type_index}\n{{");

            if td.field_count > 0 {
                out.push_str("\n\t// Fields\n");
                for i in td.field_start..td.field_start + td.field_count as i32 {
                    let Some(fd) = meta.field_defs.get(i as usize) else {
                        continue;
                    };
                    let attrs = registry
                        .type_at(fd.type_index)
                        .map(|t| t.attrs)
                        .unwrap_or(0);
                    out.push('\t');
                    out.push_str(&field_modifiers(attrs));
                    let _ = write!(
                        out,
                        "{} {}",
                        registry.name_of_index(fd.type_index),
                        meta.string(fd.name_index)
                    );
                    if attrs & FIELD_ATTRIBUTE_LITERAL != 0 {
                        if let Some(dv) = meta.field_default_value(i as usize) {
                            if dv.data_index != -1 {
                                if let Some(v) = registry.const_value(dv.type_index, dv.data_index)
                                {
                                    let _ = write!(out, " = {v}");
                                }
                            }
                        }
                    } else if let Some(offset) =
                        registry.field_offset(type_index as usize, (i - td.field_start) as usize)
                    {
                        let _ = write!(out, "; // 0x{offset:X}");
                    }
                    out.push('\n');
                }
            }

            if td.property_count > 0 {
                out.push_str("\n\t// Properties\n");
                for i in td.property_start..td.property_start + td.property_count as i32 {
                    let Some(pd) = meta.property_defs.get(i as usize) else {
                        continue;
                    };
                    out.push('\t');
                    if pd.get >= 0 {
                        if let Some(md) = meta.method_defs.get((td.method_start + pd.get) as usize)
                        {
                            out.push_str(&method_modifiers(md.flags));
                            let _ = write!(
                                out,
                                "{} {} {{ ",
                                registry.name_of_index(md.return_type),
                                meta.string(pd.name_index)
                            );
                        }
                    } else if pd.set >= 0 {
                        if let Some(md) = meta.method_defs.get((td.method_start + pd.set) as usize)
                        {
                            out.push_str(&method_modifiers(md.flags));
                            let ptype = meta
                                .parameter_defs
                                .get(md.parameter_start as usize)
                                .map(|p| p.type_index)
                                .unwrap_or(-1);
                            let _ = write!(
                                out,
                                "{} {} {{ ",
                                registry.name_of_index(ptype),
                                meta.string(pd.name_index)
                            );
                        }
                    }
                    if pd.get >= 0 {
                        out.push_str("get; ");
                    }
                    if pd.set >= 0 {
                        out.push_str("set; ");
                    }
                    out.push_str("}\n");
                }
            }

            if td.method_count > 0 {
                out.push_str("\n\t// Methods\n");
                for i in td.method_start..td.method_start + td.method_count as i32 {
                    let Some(md) = meta.method_defs.get(i as usize) else {
                        continue;
                    };
                    out.push('\n');
                    if let Some(image_index) = meta.image_of_type(type_index as usize) {
                        if let Some(regs) = registry.regs {
                            if let Some(ptr) = regs.method_pointer_for_token(image_index, md.token)
                            {
                                if ptr != 0 {
                                    if let Some(rva) = regs.pe.va_to_rva(ptr) {
                                        let _ = writeln!(
                                            out,
                                            "\t// RVA: 0x{rva:X} Offset: 0x{:X} VA: 0x{ptr:X} Slot: {}",
                                            regs.pe.rva_to_offset(rva).unwrap_or(0),
                                            md.slot
                                        );
                                    }
                                }
                            }
                        }
                    }
                    out.push('\t');
                    out.push_str(&method_modifiers(md.flags));
                    let return_type = registry.type_at(md.return_type);
                    if return_type.map(|t| t.byref).unwrap_or(false) {
                        out.push_str("ref ");
                    }
                    let mut method_name = meta.string(md.name_index).to_string();
                    for gp in meta.generic_parameters_of(md.generic_container_index) {
                        let _ = write!(method_name, "<{}>", meta.string(gp.name_index));
                    }
                    let _ = write!(
                        out,
                        "{} {method_name}(",
                        registry.name_of_index(md.return_type)
                    );
                    let mut params = Vec::new();
                    for j in 0..md.parameter_count as i32 {
                        let Some(pd) = meta.parameter_defs.get((md.parameter_start + j) as usize)
                        else {
                            continue;
                        };
                        let ptype = registry.type_at(pd.type_index);
                        let mut s = String::new();
                        if let Some(pt) = ptype {
                            if pt.byref {
                                if pt.attrs & PARAM_ATTRIBUTE_OUT != 0
                                    && pt.attrs & PARAM_ATTRIBUTE_IN == 0
                                {
                                    s.push_str("out ");
                                } else if pt.attrs & PARAM_ATTRIBUTE_OUT == 0
                                    && pt.attrs & PARAM_ATTRIBUTE_IN != 0
                                {
                                    s.push_str("in ");
                                } else {
                                    s.push_str("ref ");
                                }
                            } else {
                                if pt.attrs & PARAM_ATTRIBUTE_IN != 0 {
                                    s.push_str("[In] ");
                                }
                                if pt.attrs & PARAM_ATTRIBUTE_OUT != 0 {
                                    s.push_str("[Out] ");
                                }
                            }
                        }
                        let _ = write!(
                            s,
                            "{} {}",
                            registry.name_of_index(pd.type_index),
                            meta.string(pd.name_index)
                        );
                        params.push(s);
                    }
                    out.push_str(&params.join(", "));
                    if md.flags & METHOD_ATTRIBUTE_ABSTRACT != 0 {
                        out.push_str(");\n");
                    } else {
                        out.push_str(") { }\n");
                    }
                }
            }
            out.push_str("}\n");
        }
    }

    std::fs::write(path, out).map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn summary(meta: &Metadata) -> Result<(), String> {
    crate::ui::kv("Metadata format", format!("v{}", meta.version));
    crate::ui::kv("Images", meta.image_defs.len().to_string());
    crate::ui::kv("Assemblies", meta.assembly_defs.len().to_string());
    crate::ui::kv("Types", meta.type_defs.len().to_string());
    crate::ui::kv("Methods", meta.method_defs.len().to_string());
    crate::ui::kv("Fields", meta.field_defs.len().to_string());
    crate::ui::kv("Parameters", meta.parameter_defs.len().to_string());
    crate::ui::kv("Properties", meta.property_defs.len().to_string());
    crate::ui::kv("Events", meta.event_defs.len().to_string());
    crate::ui::kv("String literals", meta.string_literals.len().to_string());
    Ok(())
}

pub fn search(meta: &Metadata, registry: &TypeRegistry, query: &str) -> Result<(), String> {
    if query.trim().is_empty() {
        return Err("search needs a query".into());
    }
    let q = query.to_lowercase();
    let mut hits = 0usize;
    'types: for (i, td) in meta.type_defs.iter().enumerate() {
        let full = registry.qualified_name(i);
        if full.to_lowercase().contains(&q) {
            println!(
                "  type   {}  (index {i}, image {})",
                crate::ui::text(&full),
                crate::ui::text(&meta.image_name(meta.image_of_type(i).unwrap_or(0)))
            );
            hits += 1;
            if hits == 500 {
                break;
            }
        }
        for f in td.field_start..td.field_start + td.field_count as i32 {
            let Some(fd) = meta.field_defs.get(f as usize) else {
                continue;
            };
            let name = meta.string(fd.name_index);
            if name.to_lowercase().contains(&q) {
                let ty = registry.name_of_index(fd.type_index);
                let off = registry
                    .field_offset(i, (f - td.field_start) as usize)
                    .map(|o| format!(" // 0x{o:X}"))
                    .unwrap_or_default();
                println!(
                    "  field  {}",
                    crate::ui::text(&format!("{full}.{name} : {ty}{off}"))
                );
                hits += 1;
                if hits == 500 {
                    break 'types;
                }
            }
        }
        for m in td.method_start..td.method_start + td.method_count as i32 {
            let Some(md) = meta.method_defs.get(m as usize) else {
                continue;
            };
            let name = meta.string(md.name_index);
            if name.to_lowercase().contains(&q) {
                let parameters = (0..md.parameter_count as i32)
                    .filter_map(|offset| {
                        let parameter = meta
                            .parameter_defs
                            .get((md.parameter_start + offset) as usize)?;
                        let reference = if registry
                            .type_at(parameter.type_index)
                            .map(|t| t.byref)
                            .unwrap_or(false)
                        {
                            "ref "
                        } else {
                            ""
                        };
                        Some(format!(
                            "{reference}{} {}",
                            registry.name_of_index(parameter.type_index),
                            meta.string(parameter.name_index)
                        ))
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let generic_names = meta
                    .generic_parameters_of(md.generic_container_index)
                    .iter()
                    .map(|p| meta.string(p.name_index))
                    .collect::<Vec<_>>();
                let generic = if generic_names.is_empty() {
                    String::new()
                } else {
                    format!("<{}>", generic_names.join(", "))
                };
                let address = registry
                    .regs
                    .and_then(|regs| {
                        let image = meta.image_of_type(i)?;
                        let pointer = regs
                            .method_pointer_for_token(image, md.token)
                            .filter(|p| *p != 0)?;
                        let rva = regs.pe.va_to_rva(pointer)?;
                        Some(format!("RVA 0x{rva:X} / VA 0x{pointer:X}"))
                    })
                    .unwrap_or_else(|| {
                        if registry.regs.is_some() {
                            "native address unavailable".into()
                        } else {
                            "native address unavailable (metadata only)".into()
                        }
                    });
                let return_reference = if registry
                    .type_at(md.return_type)
                    .map(|t| t.byref)
                    .unwrap_or(false)
                {
                    "ref "
                } else {
                    ""
                };
                println!(
                    "  method {}",
                    crate::ui::text(&format!(
                        "{full}.{name}{generic}({parameters}) -> {return_reference}{}  [{address}]",
                        registry.name_of_index(md.return_type)
                    ))
                );
                hits += 1;
                if hits == 500 {
                    break 'types;
                }
            }
        }
    }
    println!("\n  {hits} result(s) for '{}'", crate::ui::text(query));
    if hits == 500 {
        crate::ui::info(
            "Showing the first 500 results. Use a more specific name to narrow the search.",
        );
    } else if hits == 0 {
        crate::ui::info("Try a shorter type, field or method name. Matching ignores letter case.");
    }
    Ok(())
}
