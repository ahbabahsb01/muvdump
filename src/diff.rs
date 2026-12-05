//! Compare two dumps (old vs new game build): added/removed types, changed
//! field offsets and shifted method RVAs.

use std::collections::HashMap;

use crate::export::matches_only;
use crate::json::Json;
use crate::metadata::Metadata;
use crate::types::TypeRegistry;

#[derive(Debug, Clone)]
pub struct FieldChange {
    pub ty: String,
    pub field: String,
    pub old: u32,
    pub new: u32,
}

pub struct DiffReport {
    pub label_old: String,
    pub label_new: String,
    pub types_old: usize,
    pub types_new: usize,
    pub types_added: Vec<String>,
    pub types_removed: Vec<String>,
    pub real_added: Vec<String>,
    pub real_removed: Vec<String>,
    pub generated_added: usize,
    pub generated_removed: usize,
    pub field_changes: Vec<FieldChange>,
    pub fields_added: usize,
    pub fields_removed: usize,
    pub method_rva_changes: usize,
    pub method_rva_samples: Vec<String>,
    pub methods_added: usize,
    pub methods_removed: usize,
}

/// Compiler-generated names (lambdas, iterators, display classes, anonymous
/// types) churn between builds because their indices shift; they are noise in
/// a build diff.
pub fn is_generated(name: &str) -> bool {
    name.contains('<')
        || name.contains('>')
        || name.starts_with("__")
        || name.contains("DisplayClass")
        || name.contains("AnonymousType")
        || name.contains("__c")
}

fn type_index_map(meta: &Metadata) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for i in 0..meta.type_defs.len() {
        map.entry(meta.type_name(i)).or_insert(i);
    }
    map
}

fn field_offsets(meta: &Metadata, reg: &TypeRegistry, ti: usize) -> HashMap<String, Result<u32, ()>> {
    let mut map = HashMap::new();
    let td = &meta.type_defs[ti];
    for k in 0..td.field_count as usize {
        let fi = td.field_start as usize + k;
        let name = meta.field_name(fi).to_string();
        match reg.field_offset(ti, k) {
            Some(off) => {
                map.insert(name, Ok(off));
            }
            None => {
                map.insert(name, Err(()));
            }
        }
    }
    map
}

fn method_sig(meta: &Metadata, mi: usize) -> String {
    let md = &meta.method_defs[mi];
    format!("{}/{}", meta.string(md.name_index), md.parameter_count)
}

fn method_rvas(meta: &Metadata, reg: &TypeRegistry, ti: usize) -> HashMap<String, u32> {
    let mut map = HashMap::new();
    let td = &meta.type_defs[ti];
    let image = meta.image_of_type(ti);
    for m in td.method_start..td.method_start + td.method_count as i32 {
        let Some(md) = meta.method_defs.get(m as usize) else {
            continue;
        };
        let sig = method_sig(meta, m as usize);
        let rva = image
            .and_then(|img| reg.regs.and_then(|r| r.method_pointer_for_token(img, md.token)))
            .and_then(|p| reg.regs.and_then(|r| r.pe.va_to_rva(p)));
        if let Some(rva) = rva {
            map.insert(sig, rva);
        }
    }
    map
}

pub fn diff(
    meta_a: &Metadata,
    reg_a: &TypeRegistry,
    label_a: &str,
    meta_b: &Metadata,
    reg_b: &TypeRegistry,
    label_b: &str,
    only: &[String],
) -> DiffReport {
    let map_a = type_index_map(meta_a);
    let map_b = type_index_map(meta_b);

    let mut types_added: Vec<String> = map_b
        .keys()
        .filter(|k| !map_a.contains_key(*k) && matches_only(k, only))
        .cloned()
        .collect();
    let mut types_removed: Vec<String> = map_a
        .keys()
        .filter(|k| !map_b.contains_key(*k) && matches_only(k, only))
        .cloned()
        .collect();
    types_added.sort();
    types_removed.sort();
    let real_added: Vec<String> = types_added.iter().filter(|n| !is_generated(n)).cloned().collect();
    let real_removed: Vec<String> = types_removed.iter().filter(|n| !is_generated(n)).cloned().collect();
    let generated_added = types_added.len() - real_added.len();
    let generated_removed = types_removed.len() - real_removed.len();

    let mut field_changes = Vec::new();
    let mut fields_added = 0usize;
    let mut fields_removed = 0usize;
    let mut method_rva_changes = 0usize;
    let mut method_rva_samples = Vec::new();
    let mut methods_added = 0usize;
    let mut methods_removed = 0usize;

    for (name, &ti_b) in &map_b {
        let Some(&ti_a) = map_a.get(name) else {
            continue;
        };
        if !matches_only(name, only) {
            continue;
        }
        let fa = field_offsets(meta_a, reg_a, ti_a);
        let fb = field_offsets(meta_b, reg_b, ti_b);
        for (field, off_b) in &fb {
            match (fa.get(field), off_b) {
                (Some(Ok(o_a)), Ok(o_b)) => {
                    if o_a != o_b {
                        field_changes.push(FieldChange {
                            ty: name.clone(),
                            field: field.clone(),
                            old: *o_a,
                            new: *o_b,
                        });
                    }
                }
                (None, _) => fields_added += 1,
                _ => {}
            }
        }
        for field in fa.keys() {
            if !fb.contains_key(field) {
                fields_removed += 1;
            }
        }

        if reg_a.regs.is_some() && reg_b.regs.is_some() {
            let ma = method_rvas(meta_a, reg_a, ti_a);
            let mb = method_rvas(meta_b, reg_b, ti_b);
            for (sig, rva_b) in &mb {
                match ma.get(sig) {
                    Some(rva_a) if rva_a != rva_b => {
                        method_rva_changes += 1;
                        if method_rva_samples.len() < 40 {
                            method_rva_samples.push(format!(
                                "{name}.{sig}: 0x{rva_a:X} -> 0x{rva_b:X}"
                            ));
                        }
                    }
                    None => methods_added += 1,
                    _ => {}
                }
            }
            for sig in ma.keys() {
                if !mb.contains_key(sig) {
                    methods_removed += 1;
                }
            }
        }
    }

    field_changes.sort_by(|a, b| (a.ty.as_str(), a.field.as_str()).cmp(&(b.ty.as_str(), b.field.as_str())));

    DiffReport {
        label_old: label_a.to_string(),
        label_new: label_b.to_string(),
        types_old: meta_a.type_defs.len(),
        types_new: meta_b.type_defs.len(),
        types_added,
        types_removed,
        real_added,
        real_removed,
        generated_added,
        generated_removed,
        field_changes,
        fields_added,
        fields_removed,
        method_rva_changes,
        method_rva_samples,
        methods_added,
        methods_removed,
    }
}

impl DiffReport {
    pub fn render(&self, max_rows: usize) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        let _ = writeln!(s, "diff {}\n  -> {}", self.label_old, self.label_new);
        let _ = writeln!(
            s,
            "types: {} -> {}   real +{} / -{}   (generated +{} / -{})",
            self.types_old,
            self.types_new,
            self.real_added.len(),
            self.real_removed.len(),
            self.generated_added,
            self.generated_removed
        );
        let _ = writeln!(
            s,
            "field offsets changed: {}   fields +{} / -{}",
            self.field_changes.len(),
            self.fields_added,
            self.fields_removed
        );
        let _ = writeln!(
            s,
            "method RVAs changed: {}   methods +{} / -{}",
            self.method_rva_changes, self.methods_added, self.methods_removed
        );

        if !self.real_added.is_empty() {
            let _ = writeln!(s, "\n[+] real types added ({}):", self.real_added.len());
            for t in self.real_added.iter().take(max_rows) {
                let _ = writeln!(s, "    + {t}");
            }
            if self.real_added.len() > max_rows {
                let _ = writeln!(s, "    ... {} more", self.real_added.len() - max_rows);
            }
        }
        if !self.real_removed.is_empty() {
            let _ = writeln!(s, "\n[-] real types removed ({}):", self.real_removed.len());
            for t in self.real_removed.iter().take(max_rows) {
                let _ = writeln!(s, "    - {t}");
            }
            if self.real_removed.len() > max_rows {
                let _ = writeln!(s, "    ... {} more", self.real_removed.len() - max_rows);
            }
        }
        if !self.field_changes.is_empty() {
            let _ = writeln!(
                s,
                "\n[~] field offsets changed ({}):",
                self.field_changes.len()
            );
            for c in self.field_changes.iter().take(max_rows) {
                let _ = writeln!(
                    s,
                    "    {}.{}: 0x{:X} -> 0x{:X}",
                    c.ty, c.field, c.old, c.new
                );
            }
            let _ = writeln!(s, "\n[=] suggested constant updates:");
            for c in self.field_changes.iter().take(max_rows) {
                let _ = writeln!(
                    s,
                    "    {}_{} = 0x{:X};",
                    c.ty.replace('.', "_"),
                    c.field.replace('.', "_").replace('<', "").replace('>', ""),
                    c.new
                );
            }
        }
        if !self.method_rva_samples.is_empty() {
            let _ = writeln!(
                s,
                "\n[~] method RVA shifts (showing {} of {}):",
                self.method_rva_samples.len().min(max_rows),
                self.method_rva_changes
            );
            for m in self.method_rva_samples.iter().take(max_rows) {
                let _ = writeln!(s, "    {m}");
            }
        }
        s
    }
}


// ---------------------------------------------------- offline schema diff ----

struct SchemaType {
    fields: HashMap<String, u32>,
    methods: HashMap<String, u32>,
}

fn read_type(c: &Json) -> Option<SchemaType> {
    let mut fields = HashMap::new();
    if let Some(fs) = c.get("fields").and_then(|f| f.as_arr()) {
        for f in fs {
            if let (Some(fname), Some(off)) = (
                f.get("name").and_then(|n| n.as_str()),
                f.get("offset").and_then(|o| o.as_i64()),
            ) {
                fields.insert(fname.to_string(), off as u32);
            }
        }
    }
    let mut methods = HashMap::new();
    if let Some(ms) = c.get("methods").and_then(|m| m.as_arr()) {
        for m in ms {
            if let (Some(mname), Some(rva)) = (
                m.get("name").and_then(|n| n.as_str()),
                m.get("rva").and_then(|r| r.as_i64()),
            ) {
                let nparams = m
                    .get("params")
                    .and_then(|p| p.as_arr())
                    .map(|p| p.len())
                    .unwrap_or(0);
                methods.insert(format!("{mname}/{nparams}"), rva as u32);
            }
        }
    }
    Some(SchemaType { fields, methods })
}

/// (total class count, groups keyed by fullName in file order).
fn schema_index(root: &Json) -> (usize, HashMap<String, Vec<SchemaType>>) {
    let mut total = 0usize;
    let mut map: HashMap<String, Vec<SchemaType>> = HashMap::new();
    let Some(classes) = root.get("classes").and_then(|c| c.as_arr()) else {
        return (0, map);
    };
    for c in classes {
        total += 1;
        let name = c
            .get("fullName")
            .and_then(|n| n.as_str())
            .or_else(|| c.get("name").and_then(|n| n.as_str()));
        let Some(name) = name else {
            continue;
        };
        if let Some(t) = read_type(c) {
            map.entry(name.to_string()).or_default().push(t);
        }
    }
    (total, map)
}

/// Compare two `schema.json` files without the binaries. Types are matched by
/// `fullName`; when a name repeats (nested/compiler-generated), occurrences are
/// paired in file order, so nothing is silently dropped.
pub fn schema_diff(old: &Json, new: &Json, only: &[String]) -> String {
    use std::fmt::Write;
    let (total_a, a) = schema_index(old);
    let (total_b, b) = schema_index(new);

    let mut added: Vec<String> = b
        .keys()
        .filter(|k| !a.contains_key(*k) && matches_only(k, only))
        .cloned()
        .collect();
    let mut removed: Vec<String> = a
        .keys()
        .filter(|k| !b.contains_key(*k) && matches_only(k, only))
        .cloned()
        .collect();
    added.sort();
    removed.sort();
    let real_added: Vec<String> = added.iter().filter(|n| !is_generated(n)).cloned().collect();
    let real_removed: Vec<String> = removed.iter().filter(|n| !is_generated(n)).cloned().collect();

    let mut field_changes: Vec<(String, String, u32, u32)> = Vec::new();
    let mut rva_changes = 0usize;
    let mut rva_samples: Vec<String> = Vec::new();
    for (name, gb) in &b {
        let Some(ga) = a.get(name) else {
            continue;
        };
        if !matches_only(name, only) {
            continue;
        }
        for (ta, tb) in ga.iter().zip(gb.iter()) {
            for (f, ob) in &tb.fields {
                if let Some(oa) = ta.fields.get(f) {
                    if oa != ob {
                        field_changes.push((name.clone(), f.clone(), *oa, *ob));
                    }
                }
            }
            for (sig, rb) in &tb.methods {
                if let Some(ra) = ta.methods.get(sig) {
                    if ra != rb {
                        rva_changes += 1;
                        if rva_samples.len() < 40 {
                            rva_samples.push(format!("{name}.{sig}: 0x{ra:X} -> 0x{rb:X}"));
                        }
                    }
                }
            }
        }
    }
    field_changes.sort();

    let mut s = String::new();
    let _ = writeln!(s, "schema diff (offline, no binaries)");
    let _ = writeln!(
        s,
        "types: {total_a} -> {total_b}   real +{} / -{}   (generated +{} / -{})",
        real_added.len(),
        real_removed.len(),
        added.len() - real_added.len(),
        removed.len() - real_removed.len()
    );
    let _ = writeln!(s, "field offsets changed: {}", field_changes.len());
    let _ = writeln!(s, "method RVAs changed: {rva_changes}");
    if !real_added.is_empty() {
        let _ = writeln!(s, "\n[+] real types added:");
        for t in real_added.iter().take(100) {
            let _ = writeln!(s, "    + {t}");
        }
    }
    if !real_removed.is_empty() {
        let _ = writeln!(s, "\n[-] real types removed:");
        for t in real_removed.iter().take(100) {
            let _ = writeln!(s, "    - {t}");
        }
    }
    if !field_changes.is_empty() {
        let _ = writeln!(s, "\n[~] field offsets changed:");
        for (ty, f, oa, ob) in field_changes.iter().take(100) {
            let _ = writeln!(s, "    {ty}.{f}: 0x{oa:X} -> 0x{ob:X}");
        }
    }
    if !rva_samples.is_empty() {
        let _ = writeln!(
            s,
            "\n[~] method RVA shifts (showing {} of {rva_changes}):",
            rva_samples.len()
        );
        for m in rva_samples.iter().take(40) {
            let _ = writeln!(s, "    {m}");
        }
    }
    s
}
