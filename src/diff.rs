//! Compare two dumps (old vs new game build): added/removed types, changed
//! field offsets and shifted method RVAs.

use std::collections::HashMap;

use crate::json::Json;
use crate::metadata::Metadata;
use crate::types::TypeRegistry;

fn matches_only(identity: &str, only: &[String]) -> bool {
    let name = identity
        .strip_prefix('[')
        .and_then(|s| s.split_once("] "))
        .map(|(_, name)| name)
        .unwrap_or(identity);
    crate::export::matches_only(name, only) || crate::export::matches_only(identity, only)
}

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

fn type_index_map(meta: &Metadata, reg: &TypeRegistry) -> Result<HashMap<String, usize>, String> {
    let mut map = HashMap::new();
    for i in 0..meta.type_defs.len() {
        let image = meta
            .image_of_type(i)
            .map(|img| meta.string(meta.image_defs[img].name_index))
            .unwrap_or("?");
        let name = format!("[{image}] {}", reg.qualified_name(i));
        if map.insert(name.clone(), i).is_some() {
            return Err(format!(
                "ambiguous type identity: {name}; refusing to compare unrelated definitions"
            ));
        }
    }
    Ok(map)
}

fn field_offsets(
    meta: &Metadata,
    reg: &TypeRegistry,
    ti: usize,
) -> HashMap<String, Result<u32, ()>> {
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

fn method_sig(meta: &Metadata, reg: &TypeRegistry, mi: usize) -> String {
    let md = &meta.method_defs[mi];
    let arity = meta
        .generic_containers
        .get(md.generic_container_index as usize)
        .map(|g| g.type_argc)
        .unwrap_or(0);
    let parameters = (0..md.parameter_count as i32)
        .filter_map(|j| meta.parameter_defs.get((md.parameter_start + j) as usize))
        .map(|p| {
            let by_ref = reg
                .types
                .get(p.type_index as usize)
                .and_then(|t| *t)
                .map(|t| t.byref)
                .unwrap_or(false);
            crate::json::quote(&format!(
                "{}{}",
                if by_ref { "ref " } else { "" },
                reg.name_of_index(p.type_index)
            ))
        })
        .collect::<Vec<_>>()
        .join(",");
    let return_by_ref = reg
        .type_at(md.return_type)
        .map(|t| t.byref)
        .unwrap_or(false);
    let return_type = crate::json::quote(&format!(
        "{}{}",
        if return_by_ref { "ref " } else { "" },
        reg.name_of_index(md.return_type)
    ));
    format!(
        "{}`{arity}({parameters})->{return_type}",
        meta.string(md.name_index)
    )
}

fn method_rvas(meta: &Metadata, reg: &TypeRegistry, ti: usize) -> HashMap<String, u32> {
    let mut map = HashMap::new();
    let td = &meta.type_defs[ti];
    let image = meta.image_of_type(ti);
    for m in td.method_start..td.method_start + td.method_count as i32 {
        let Some(md) = meta.method_defs.get(m as usize) else {
            continue;
        };
        let sig = method_sig(meta, reg, m as usize);
        let rva = image
            .and_then(|img| {
                reg.regs
                    .and_then(|r| r.method_pointer_for_token(img, md.token))
            })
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
) -> Result<DiffReport, String> {
    let map_a = type_index_map(meta_a, reg_a)?;
    let map_b = type_index_map(meta_b, reg_b)?;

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
    let real_added: Vec<String> = types_added
        .iter()
        .filter(|n| !is_generated(n))
        .cloned()
        .collect();
    let real_removed: Vec<String> = types_removed
        .iter()
        .filter(|n| !is_generated(n))
        .cloned()
        .collect();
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
                            method_rva_samples
                                .push(format!("{name}.{sig}: 0x{rva_a:X} -> 0x{rva_b:X}"));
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

    field_changes
        .sort_by(|a, b| (a.ty.as_str(), a.field.as_str()).cmp(&(b.ty.as_str(), b.field.as_str())));

    Ok(DiffReport {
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
    })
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

fn read_type(c: &Json) -> Result<SchemaType, String> {
    let mut fields = HashMap::new();
    let fs = c
        .get("fields")
        .and_then(Json::as_arr)
        .ok_or("schema type needs a fields array")?;
    for f in fs {
        let fname = f
            .get("name")
            .and_then(Json::as_str)
            .ok_or("schema field needs a name")?;
        if let Some(offset) = f.get("offset") {
            let off = json_u32(offset, "field offset")?;
            if fields.insert(fname.to_string(), off).is_some() {
                return Err(format!("ambiguous field in schema: {fname}"));
            }
        }
    }
    let mut methods = HashMap::new();
    let ms = c
        .get("methods")
        .and_then(Json::as_arr)
        .ok_or("schema type needs a methods array")?;
    for m in ms {
        let mname = m
            .get("name")
            .and_then(Json::as_str)
            .ok_or("schema method needs a name")?;
        let params = m
            .get("params")
            .and_then(Json::as_arr)
            .ok_or("schema method needs a params array")?;
        let mut types = Vec::new();
        for p in params {
            let ty = p
                .get("type")
                .and_then(Json::as_str)
                .ok_or("schema parameter needs a type")?;
            let by_ref = match p.get("byRef") {
                None | Some(Json::Bool(false)) => false,
                Some(Json::Bool(true)) => true,
                _ => return Err("schema parameter byRef must be boolean".into()),
            };
            types.push(crate::json::quote(&format!(
                "{}{ty}",
                if by_ref { "ref " } else { "" }
            )));
        }
        let arity = m
            .get("genericArity")
            .map(|v| json_u32(v, "generic arity"))
            .transpose()?
            .unwrap_or(0);
        if let Some(rva) = m.get("rva") {
            let return_type = m
                .get("return")
                .and_then(Json::as_str)
                .ok_or("schema method needs a return type")?;
            let return_by_ref = match m.get("returnByRef") {
                None | Some(Json::Bool(false)) => false,
                Some(Json::Bool(true)) => true,
                _ => return Err("schema method returnByRef must be boolean".into()),
            };
            let return_type = crate::json::quote(&format!(
                "{}{return_type}",
                if return_by_ref { "ref " } else { "" }
            ));
            let key = format!("{mname}`{arity}({})->{return_type}", types.join(","));
            if methods
                .insert(key.clone(), json_u32(rva, "method RVA")?)
                .is_some()
            {
                return Err(format!("ambiguous method signature {key}; regenerate schema.json with the current tool"));
            }
        }
    }
    Ok(SchemaType { fields, methods })
}

fn json_u32(value: &Json, label: &str) -> Result<u32, String> {
    value
        .as_i64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("{label} must be an integer from 0 to {}", u32::MAX))
}

/// Validate schemas rather than reporting a successful empty diff for build.json.
fn schema_index(root: &Json) -> Result<(usize, HashMap<String, SchemaType>), String> {
    let mut map = HashMap::new();
    let classes = root
        .get("classes")
        .and_then(Json::as_arr)
        .ok_or("expected schema.json with a classes array (not build.json)")?;
    for c in classes {
        let name = c
            .get("fullName")
            .and_then(|n| n.as_str())
            .or_else(|| c.get("name").and_then(|n| n.as_str()));
        let name = name.ok_or("schema type needs fullName or name")?;
        let image = c
            .get("image")
            .and_then(Json::as_str)
            .ok_or("schema type needs an image name")?;
        let key = format!("[{image}] {name}");
        if map.insert(key.clone(), read_type(c)?).is_some() {
            return Err(format!(
                "ambiguous type identity: {key}; regenerate schema.json with the current tool"
            ));
        }
    }
    Ok((classes.len(), map))
}

/// Compare two `schema.json` files without the binaries. Types are matched by
/// image + qualified name; ambiguous identities are errors, never silently zipped.
pub fn schema_diff(old: &Json, new: &Json, only: &[String]) -> Result<String, String> {
    use std::fmt::Write;
    let (total_a, a) = schema_index(old)?;
    let (total_b, b) = schema_index(new)?;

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
    let real_removed: Vec<String> = removed
        .iter()
        .filter(|n| !is_generated(n))
        .cloned()
        .collect();

    let mut field_changes: Vec<(String, String, u32, u32)> = Vec::new();
    let mut rva_changes = 0usize;
    let mut rva_samples: Vec<String> = Vec::new();
    for (name, tb) in &b {
        let Some(ta) = a.get(name) else {
            continue;
        };
        if !matches_only(name, only) {
            continue;
        }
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
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_requires_correct_shape_and_unique_image_type_identity() {
        assert!(schema_diff(
            &crate::json::parse("{}").unwrap(),
            &crate::json::parse("{}").unwrap(),
            &[]
        )
        .is_err());
        let types = r#"{"classes":[{"image":"A.dll","fullName":"Outer.Item","fields":[],"methods":[]},{"image":"B.dll","fullName":"Outer.Item","fields":[],"methods":[]}]}"#;
        let valid = crate::json::parse(types).unwrap();
        assert!(schema_diff(&valid, &valid, &[])
            .unwrap()
            .contains("types: 2 -> 2"));
        let duplicate = crate::json::parse(&types.replace("B.dll", "A.dll")).unwrap();
        assert!(schema_diff(&duplicate, &valid, &[]).is_err());
    }

    #[test]
    fn schema_compares_same_arity_overloads_independently() {
        let old = r#"{"classes":[{"image":"Api.dll","fullName":"PawnId","fields":[],"methods":[{"name":"Equals","return":"bool","params":[{"type":"object"}],"rva":1},{"name":"Equals","return":"bool","params":[{"type":"PawnId"}],"rva":2}]}]}"#;
        let new = old.replace("\"rva\":1", "\"rva\":3");
        let report = schema_diff(
            &crate::json::parse(old).unwrap(),
            &crate::json::parse(&new).unwrap(),
            &[],
        )
        .unwrap();
        assert!(report.contains("method RVAs changed: 1"));
        let invalid = crate::json::parse(&old.replace("\"rva\":1", "\"rva\":-1")).unwrap();
        assert!(schema_diff(&invalid, &invalid, &[]).is_err());
    }

    #[test]
    fn conversion_operators_are_distinguished_by_return_type() {
        let old = r#"{"classes":[{"image":"Json.dll","fullName":"JsonData","fields":[],"methods":[{"name":"op_Explicit","return":"int","params":[{"type":"JsonData"}],"rva":1},{"name":"op_Explicit","return":"long","params":[{"type":"JsonData"}],"rva":2}]}]}"#;
        let new = old.replace("\"rva\":1", "\"rva\":3");
        let report = schema_diff(
            &crate::json::parse(old).unwrap(),
            &crate::json::parse(&new).unwrap(),
            &[],
        )
        .unwrap();
        assert!(report.contains("method RVAs changed: 1"));
    }

    #[test]
    fn schema_filters_accept_fully_qualified_names_after_image_identity() {
        let old = r#"{"classes":[{"image":"Api.dll","fullName":"Assets.Api.Client.StatusView","fields":[{"name":"hp","offset":16}],"methods":[]}]}"#;
        let new = old.replace("\"offset\":16", "\"offset\":24");
        let old = crate::json::parse(old).unwrap();
        let new = crate::json::parse(&new).unwrap();
        for name in [
            "StatusView",
            "Assets.Api.Client.StatusView",
            "[Api.dll] Assets.Api.Client.StatusView",
        ] {
            assert!(
                schema_diff(&old, &new, &[name.into()])
                    .unwrap()
                    .contains("field offsets changed: 1"),
                "filter {name}"
            );
        }
        assert!(schema_diff(&old, &new, &["OtherType".into()])
            .unwrap()
            .contains("field offsets changed: 0"));
    }
}
