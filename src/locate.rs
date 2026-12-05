//! Locate the IL2CPP metadata + binary, either from an explicit game folder
//! or by auto-scanning common install locations.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Paths {
    pub meta: PathBuf,
    pub asm: PathBuf,
    pub root: PathBuf,
}

fn loose(root: &Path) -> Option<Paths> {
    let meta = root.join("global-metadata.dat");
    let asm = root.join("GameAssembly.dll");
    if meta.is_file() && asm.is_file() {
        return Some(Paths {
            meta,
            asm,
            root: root.to_path_buf(),
        });
    }
    None
}

/// Standard Unity layout: `<root>/<name>_Data/il2cpp_data/Metadata/global-metadata.dat`
fn standard(root: &Path) -> Option<Paths> {
    let asm = root.join("GameAssembly.dll");
    if !asm.is_file() {
        return None;
    }
    let data = find_data_dir(root)?;
    let meta = data
        .join("il2cpp_data")
        .join("Metadata")
        .join("global-metadata.dat");
    if meta.is_file() {
        return Some(Paths {
            meta,
            asm,
            root: root.to_path_buf(),
        });
    }
    None
}

fn find_data_dir(root: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(root).ok()?;
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                if name.ends_with("_Data") {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Resolve from a specific folder, trying both layouts.
pub fn resolve(root: &Path) -> Option<Paths> {
    standard(root).or_else(|| loose(root))
}

/// Resolve from explicit overrides first, then the folder, then auto-locate.
pub fn resolve_explicit(
    root: Option<&Path>,
    meta_override: Option<&Path>,
    asm_override: Option<&Path>,
) -> Option<Paths> {
    if let (Some(meta), Some(asm)) = (meta_override, asm_override) {
        return Some(Paths {
            meta: meta.to_path_buf(),
            asm: asm.to_path_buf(),
            root: root.map(|p| p.to_path_buf()).unwrap_or_default(),
        });
    }
    if let Some(meta) = meta_override {
        // asm next to the override or in root
        let asm = root
            .map(|r| r.join("GameAssembly.dll"))
            .filter(|p| p.is_file())
            .or_else(|| meta.parent().map(|p| p.join("GameAssembly.dll")).filter(|p| p.is_file()));
        if let Some(asm) = asm {
            return Some(Paths {
                meta: meta.to_path_buf(),
                asm,
                root: root.map(|p| p.to_path_buf()).unwrap_or_default(),
            });
        }
    }
    if let Some(root) = root {
        if let Some(p) = resolve(root) {
            return Some(p);
        }
        // allow a folder that only holds metadata + dll in different subpaths
        if let (Some(meta), asm) = (
            find_any_metadata(root),
            root.join("GameAssembly.dll"),
        ) {
            if let Some(meta) = meta {
                if asm.is_file() {
                    return Some(Paths {
                        meta,
                        asm,
                        root: root.to_path_buf(),
                    });
                }
            }
        }
    }
    locate()
}

fn find_any_metadata(root: &Path) -> Option<Option<PathBuf>> {
    let direct = root.join("global-metadata.dat");
    if direct.is_file() {
        return Some(Some(direct));
    }
    if let Some(data) = find_data_dir(root) {
        let m = data
            .join("il2cpp_data")
            .join("Metadata")
            .join("global-metadata.dat");
        if m.is_file() {
            return Some(Some(m));
        }
    }
    Some(None)
}

fn candidate_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        let mut cur = Some(cwd.as_path());
        while let Some(c) = cur {
            roots.push(c.to_path_buf());
            cur = c.parent();
        }
    }
    roots.push(PathBuf::from(r"D:\muv-luv"));
    roots.push(PathBuf::from(r"D:\MuvLuvDamagePlugin"));
    for base in [r"D:\", r"C:\", r"C:\Games", r"C:\Program Files"] {
        let base = PathBuf::from(base);
        if !base.is_dir() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(&base) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    roots.push(p);
                }
            }
        }
    }
    if let Some(home) = std::env::var_os("USERPROFILE") {
        let home = PathBuf::from(home);
        for sub in ["Downloads", "Desktop", "Documents"] {
            roots.push(home.join(sub));
        }
    }
    roots.extend(steam_common_roots());
    roots
}

/// `<steam>\steamapps\common` for every Steam library, from the registry and
/// `libraryfolders.vdf`.
fn steam_common_roots() -> Vec<PathBuf> {
    let mut libs: Vec<PathBuf> = Vec::new();
    let mut steam_root: Option<PathBuf> = None;
    // Steam install path from the registry (no winapi: use `reg query`).
    if let Ok(o) = std::process::Command::new("reg")
        .args(["query", r"HKCU\Software\Valve\Steam", "/v", "SteamPath"])
        .output()
    {
        let s = String::from_utf8_lossy(&o.stdout);
        if let Some(rest) = s.split("REG_SZ").nth(1) {
            let p = rest.trim();
            if !p.is_empty() {
                steam_root = Some(PathBuf::from(p));
            }
        }
    }
    if let Some(root) = &steam_root {
        libs.push(root.clone());
        let vdf = root.join("steamapps").join("libraryfolders.vdf");
        if let Ok(text) = std::fs::read_to_string(&vdf) {
            for line in text.lines() {
                if !line.contains("\"path\"") {
                    continue;
                }
                // "path"  "D:\\SteamLibrary": value is the 3rd quoted segment
                let parts: Vec<&str> = line.split('"').collect();
                if parts.len() >= 4 {
                    let p = parts[3].replace("\\\\", "\\");
                    if !p.is_empty() {
                        libs.push(PathBuf::from(p));
                    }
                }
            }
        }
    }
    libs.into_iter()
        .map(|l| l.join("steamapps").join("common"))
        .filter(|p| p.is_dir())
        .collect()
}

/// Every distinct game folder that resolves (explicit + auto scan), deduped.
pub fn candidates() -> Vec<Paths> {
    let mut out: Vec<Paths> = Vec::new();
    let mut seen: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    for root in candidate_roots() {
        if let Some(p) = resolve(&root) {
            if seen.insert(p.root.clone()) {
                out.push(p);
            }
        }
        if let Ok(entries) = std::fs::read_dir(&root) {
            for e in entries.flatten() {
                let sub = e.path();
                if sub.is_dir() {
                    if let Some(p) = resolve(&sub) {
                        if seen.insert(p.root.clone()) {
                            out.push(p);
                        }
                    }
                }
            }
        }
    }
    out
}


/// Auto-scan known locations for a metadata + binary pair.
pub fn locate() -> Option<Paths> {
    for root in candidate_roots() {
        // Only directories that plausibly host the game (has a _Data dir or the dll).
        if let Some(p) = resolve(&root) {
            return Some(p);
        }
        // depth-2: look for a nested folder holding the pair
        if let Ok(entries) = std::fs::read_dir(&root) {
            for e in entries.flatten() {
                let sub = e.path();
                if sub.is_dir() {
                    if let Some(p) = resolve(&sub) {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}
