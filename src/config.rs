//! Tiny persisted config: remembers the last game folder so `auto` finds it
//! without arguments. Stored at `%APPDATA%\muvdump\config.json`.

use std::path::{Path, PathBuf};

fn config_path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).or_else(|| {
        std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("AppData/Roaming"))
    })?;
    Some(base.join("muvdump").join("config.json"))
}

pub fn last_game() -> Option<PathBuf> {
    let path = config_path()?;
    let text = std::fs::read_to_string(&path).ok()?;
    let json = crate::json::parse(&text).ok()?;
    let p = PathBuf::from(json.get("lastGame")?.as_str()?);
    if p.as_os_str().is_empty() {
        None
    } else {
        Some(p)
    }
}

pub fn save_last_game(dir: &Path) -> Result<(), String> {
    let Some(path) = config_path() else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let escaped = crate::json::quote(&dir.display().to_string());
    let body = format!("{{\n  \"lastGame\": {escaped}\n}}\n");
    std::fs::write(&path, body).map_err(|e| format!("write {}: {e}", path.display()))
}
