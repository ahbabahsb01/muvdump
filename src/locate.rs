//! Locate IL2CPP files without game names, build numbers or machine-specific paths.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Paths {
    pub meta: PathBuf,
    pub asm: PathBuf,
    pub root: PathBuf,
}

#[derive(Debug, Default)]
pub struct GameInfo {
    pub product: Option<String>,
    pub company: Option<String>,
    pub unity_version: Option<String>,
}

/// Optional identity from Unity's own files. Missing information is not guessed.
pub fn game_info(paths: &Paths) -> GameInfo {
    let mut info = GameInfo::default();
    let Some(data) = paths.meta.ancestors().nth(3) else {
        return info;
    };
    if data
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.ends_with("_Data"))
        != Some(true)
    {
        return info;
    }
    let mut text = String::new();
    if std::fs::File::open(data.join("app.info"))
        .and_then(|file| file.take(4096).read_to_string(&mut text))
        .is_ok()
    {
        let mut lines = text
            .lines()
            .map(str::trim)
            .map(|s| s.trim_start_matches('\u{feff}'));
        info.company = lines.next().filter(|s| !s.is_empty()).map(str::to_string);
        info.product = lines.next().filter(|s| !s.is_empty()).map(str::to_string);
    }
    if let Ok(file) = std::fs::File::open(data.join("globalgamemanagers")) {
        let mut header = Vec::new();
        if file.take(256).read_to_end(&mut header).is_ok() {
            info.unity_version = unity_version(&header);
        }
    }
    info
}

fn unity_version(header: &[u8]) -> Option<String> {
    let format = u32::from_be_bytes(header.get(8..12)?.try_into().ok()?);
    if !(9..=30).contains(&format) {
        return None;
    }
    let offset = if format >= 22 { 48 } else { 20 };
    let bytes = header.get(offset..)?;
    let end = bytes.iter().position(|&b| b == 0)?;
    let text = std::str::from_utf8(&bytes[..end]).ok()?;
    if text.len() <= 40
        && text.starts_with(|c: char| c.is_ascii_digit())
        && text.contains('.')
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
    {
        Some(text.to_string())
    } else {
        None
    }
}

/// All valid layouts in one folder, in stable order. Ignore unrelated *_Data folders.
fn metadata_files(root: &Path) -> Vec<PathBuf> {
    let mut metas = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.ends_with("_Data"))
                    == Some(true)
            {
                let meta = p.join("il2cpp_data/Metadata/global-metadata.dat");
                if meta.is_file() {
                    metas.push(meta);
                }
            }
        }
    }
    let loose = root.join("global-metadata.dat");
    if loose.is_file() {
        metas.push(loose);
    }
    metas.sort();
    metas
}

/// Enumerate existing DLL/metadata pairs; compatibility still needs verification.
pub fn resolve_all(root: &Path) -> Vec<Paths> {
    if !root.join("GameAssembly.dll").is_file() {
        return Vec::new();
    }
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let asm = root.join("GameAssembly.dll");
    metadata_files(&root)
        .into_iter()
        .map(|meta| Paths {
            meta,
            asm: asm.clone(),
            root: root.clone(),
        })
        .collect()
}

/// Resolve one unambiguous layout. Never select an arbitrary metadata file.
pub fn resolve(root: &Path) -> Option<Paths> {
    let mut paths = resolve_all(root);
    if paths.len() == 1 {
        paths.pop()
    } else {
        None
    }
}

/// Explicit options are authoritative: a bad path must not fall back to another game.
pub fn resolve_explicit(
    root: Option<&Path>,
    meta_override: Option<&Path>,
    asm_override: Option<&Path>,
) -> Result<Paths, String> {
    resolve_options(root, meta_override, asm_override, true)
}

/// Metadata-only commands may inspect an extracted file without a game binary.
pub fn resolve_metadata(root: Option<&Path>, meta: Option<&Path>) -> Result<Paths, String> {
    resolve_options(root, meta, None, false)
}

fn resolve_options(
    root: Option<&Path>,
    meta_override: Option<&Path>,
    asm_override: Option<&Path>,
    needs_binary: bool,
) -> Result<Paths, String> {
    if let Some(root) = root {
        if !root.is_dir() {
            return Err(format!("game folder does not exist: {}", root.display()));
        }
    }
    let inferred_root = asm_override.and_then(Path::parent).or_else(|| {
        meta_override.and_then(|m| {
            m.ancestors()
                .skip(1)
                .find(|p| p.join("GameAssembly.dll").is_file())
                .or_else(|| if needs_binary { None } else { m.parent() })
        })
    });
    let root = root
        .or(inferred_root)
        .ok_or("provide a game folder or a DLL/metadata path")?;
    let root = if root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        root
    };
    let asm = asm_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("GameAssembly.dll"));
    if needs_binary && !asm.is_file() {
        return Err(format!("binary not found: {}", asm.display()));
    }
    let meta = if let Some(meta) = meta_override {
        meta.to_path_buf()
    } else {
        let mut found = metadata_files(root);
        match found.len() {
            1 => found.pop().unwrap(),
            0 => {
                return Err(format!(
                    "no global-metadata.dat found in {}; choose the game folder, not its launcher",
                    root.display()
                ))
            }
            _ => {
                return Err(format!(
                    "multiple metadata files in {}; use --meta to choose one",
                    root.display()
                ))
            }
        }
    };
    if !meta.is_file() {
        return Err(format!("metadata not found: {}", meta.display()));
    }
    Ok(Paths {
        meta: meta.canonicalize().unwrap_or(meta),
        asm: asm.canonicalize().unwrap_or(asm),
        root: root.canonicalize().unwrap_or_else(|_| root.to_path_buf()),
    })
}

fn candidate_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for location in [
        std::env::current_dir().ok(),
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf)),
    ]
    .into_iter()
    .flatten()
    {
        roots.extend(location.ancestors().map(Path::to_path_buf));
    }
    if let Some(saved) = crate::config::last_game() {
        roots.push(saved);
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetLogicalDrives() -> u32;
        }
        let drives = unsafe { GetLogicalDrives() };
        for n in 0..26 {
            if drives & (1 << n) != 0 {
                let root = PathBuf::from(format!("{}:\\", (b'A' + n) as char));
                roots.push(root.clone());
                roots.push(root.join("Games"));
                roots.push(root.join("Program Files"));
                roots.push(root.join("Program Files (x86)"));
            }
        }
    }
    for key in ["USERPROFILE", "HOME"] {
        if let Some(home) = std::env::var_os(key) {
            for sub in ["Downloads", "Desktop", "Documents", "Games"] {
                roots.push(PathBuf::from(&home).join(sub));
            }
        }
    }
    roots.extend(steam_common_roots());
    roots
}

fn steam_common_roots() -> Vec<PathBuf> {
    let mut libs = Vec::new();
    #[cfg(windows)]
    if let Ok(output) = std::process::Command::new("reg")
        .args(["query", r"HKCU\Software\Valve\Steam", "/v", "SteamPath"])
        .output()
    {
        if output.status.success() {
            if let Some(rest) = String::from_utf8_lossy(&output.stdout)
                .split("REG_SZ")
                .nth(1)
            {
                if !rest.trim().is_empty() {
                    libs.push(PathBuf::from(rest.trim()));
                }
            }
        }
    }
    for key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(base) = std::env::var_os(key) {
            libs.push(PathBuf::from(base).join("Steam"));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        libs.push(PathBuf::from(home).join(".steam/steam"));
    }
    for root in libs.clone() {
        if let Ok(text) = std::fs::read_to_string(root.join("steamapps/libraryfolders.vdf")) {
            for line in text.lines() {
                let parts: Vec<_> = line.split('"').collect();
                if parts.len() >= 4 && parts[1] == "path" && !parts[3].is_empty() {
                    libs.push(PathBuf::from(parts[3].replace("\\\\", "\\")));
                }
            }
        }
    }
    libs.into_iter()
        .map(|p| p.join("steamapps/common"))
        .filter(|p| p.is_dir())
        .collect()
}

/// Bounded scan: each root and its immediate children, not a recursive disk crawl.
pub fn candidates() -> Vec<Paths> {
    scan_roots(candidate_roots())
}

fn scan_roots(roots: Vec<PathBuf>) -> Vec<Paths> {
    let mut found = Vec::new();
    let mut visited = HashSet::new();
    let mut pairs = HashSet::new();
    for root in roots {
        let mut dirs = vec![root.clone()];
        if let Ok(entries) = std::fs::read_dir(&root) {
            dirs.extend(
                entries
                    .flatten()
                    .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
                    .map(|e| e.path()),
            );
        }
        dirs.sort();
        for dir in dirs {
            let dir = dir.canonicalize().unwrap_or(dir);
            if !visited.insert(dir.clone()) {
                continue;
            }
            for paths in resolve_all(&dir) {
                if pairs.insert(paths.meta.clone()) {
                    found.push(paths);
                }
            }
        }
    }
    found.sort_by(|a, b| a.meta.cmp(&b.meta));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "muvdump-locate-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&root).unwrap();
            Self(root)
        }
        fn standard(&self, name: &str) -> PathBuf {
            let dir = self.0.join(format!("{name}_Data/il2cpp_data/Metadata"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(self.0.join("GameAssembly.dll"), []).unwrap();
            let meta = dir.join("global-metadata.dat");
            std::fs::write(&meta, []).unwrap();
            meta
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn skips_unrelated_data_folder_and_deduplicates_roots() {
        let f = Fixture::new();
        std::fs::create_dir_all(f.0.join("AAA_Data")).unwrap();
        f.standard("RenamedClient");
        assert!(resolve(&f.0).is_some());
        assert_eq!(scan_roots(vec![f.0.clone(), f.0.clone()]).len(), 1);
    }

    #[test]
    fn explicit_paths_never_fall_back_and_partial_overrides_work() {
        let f = Fixture::new();
        let meta = f.standard("AnyGame");
        let asm = f.0.join("GameAssembly.dll");
        assert_eq!(
            resolve_explicit(None, None, Some(&asm)).unwrap().meta,
            meta.canonicalize().unwrap()
        );
        assert_eq!(
            resolve_explicit(None, Some(&meta), None).unwrap().asm,
            asm.canonicalize().unwrap()
        );
        assert!(resolve_explicit(Some(&f.0.join("missing")), None, None).is_err());
        assert!(resolve_explicit(Some(&f.0), Some(&f.0.join("missing.dat")), None).is_err());
        assert!(resolve_explicit(Some(&f.0), None, Some(&f.0.join("missing.dll"))).is_err());
        let renamed = f.0.join("custom-binary.dll");
        std::fs::rename(asm, &renamed).unwrap();
        assert!(resolve_explicit(None, None, Some(&renamed)).is_ok());
    }

    #[test]
    fn multiple_layouts_require_a_choice() {
        let f = Fixture::new();
        let chosen = f.standard("First");
        f.standard("Second");
        assert!(resolve(&f.0).is_none());
        assert_eq!(scan_roots(vec![f.0.clone()]).len(), 2);
        assert!(resolve_explicit(Some(&f.0), None, None).is_err());
        assert!(resolve_explicit(Some(&f.0), Some(&chosen), None).is_ok());
    }

    #[test]
    fn identity_is_optional_and_unity_version_comes_from_serialized_header() {
        let f = Fixture::new();
        f.standard("Client");
        let paths = resolve(&f.0).unwrap();
        assert!(game_info(&paths).product.is_none());
        let data = f.0.join("Client_Data");
        std::fs::write(data.join("app.info"), "Example Studio\nExample Game\n").unwrap();
        let mut header = vec![0; 48];
        header[8..12].copy_from_slice(&22u32.to_be_bytes());
        header.extend_from_slice(b"6000.0.59f2\0");
        std::fs::write(data.join("globalgamemanagers"), &header).unwrap();
        let info = game_info(&paths);
        assert_eq!(info.product.as_deref(), Some("Example Game"));
        assert_eq!(info.unity_version.as_deref(), Some("6000.0.59f2"));
        assert!(unity_version(&[0; 64]).is_none());
        header.truncate(50);
        assert!(unity_version(&header).is_none());
    }
}
