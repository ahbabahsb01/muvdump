//! Tiny persisted config: remembers the last game folder so `auto` finds it
//! without arguments. Stored at `%APPDATA%\muvdump\config.json`.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::locate::Paths;

fn config_path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).or_else(|| {
        std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("AppData/Roaming"))
    })?;
    Some(base.join("muvdump").join("config.json"))
}

fn read_config() -> Option<crate::json::Json> {
    let path = config_path()?;
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(65537)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() > 65536 {
        return None;
    }
    crate::json::parse(&text).ok()
}

pub fn last_game() -> Option<PathBuf> {
    let json = read_config()?;
    let p = PathBuf::from(json.get("lastGame")?.as_str()?);
    if p.as_os_str().is_empty() {
        None
    } else {
        Some(p)
    }
}

pub fn last_paths() -> Option<Paths> {
    let json = read_config()?;
    let root = Path::new(json.get("lastGame")?.as_str()?);
    match (json.get("metadata"), json.get("binary")) {
        (Some(meta), Some(asm)) => crate::locate::resolve_explicit(
            Some(root),
            Some(Path::new(meta.as_str()?)),
            Some(Path::new(asm.as_str()?)),
        )
        .ok(),
        (None, None) => crate::locate::resolve(root),
        _ => None,
    }
}

pub fn save_last_game(dir: &Path) -> Result<(), String> {
    save_config(format!(
        "{{\n  \"lastGame\": {}\n}}\n",
        crate::json::quote(&dir.display().to_string())
    ))
}

pub fn save_paths(paths: &Paths) -> Result<(), String> {
    save_config(format!(
        "{{\n  \"lastGame\": {},\n  \"metadata\": {},\n  \"binary\": {}\n}}\n",
        crate::json::quote(&paths.root.display().to_string()),
        crate::json::quote(&paths.meta.display().to_string()),
        crate::json::quote(&paths.asm.display().to_string()),
    ))
}

fn save_config(body: String) -> Result<(), String> {
    let Some(path) = config_path() else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    let result = std::fs::write(&temp, body)
        .and_then(|_| std::fs::rename(&temp, &path))
        .map_err(|e| format!("save {}: {e}", path.display()));
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}
