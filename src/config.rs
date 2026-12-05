//! Tiny persisted config: remembers the last game folder so `auto` finds it
//! without arguments. Stored at `%APPDATA%\muvdump\config.json`.

use std::path::{Path, PathBuf};

fn config_path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("AppData/Roaming")))?;
    Some(base.join("muvdump").join("config.json"))
}

pub fn last_game() -> Option<PathBuf> {
    let path = config_path()?;
    let text = std::fs::read_to_string(&path).ok()?;
    let key = "\"lastGame\"";
    let idx = text.find(key)?;
    let rest = &text[idx + key.len()..];
    let colon = rest.find(':')?;
    let rest = &rest[colon + 1..];
    let start = rest.find('"')? + 1;
    let rest = &rest[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            }
            c => out.push(c),
        }
    }
    let p = PathBuf::from(out);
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
    let escaped = dir.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
    let body = format!("{{\n  \"lastGame\": \"{escaped}\"\n}}\n");
    std::fs::write(&path, body).map_err(|e| format!("write {}: {e}", path.display()))
}
