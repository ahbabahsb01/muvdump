//! Console layout and readable progress, with plain text for redirected output.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

static COLOR: AtomicBool = AtomicBool::new(false);
static QUIET: AtomicBool = AtomicBool::new(false);

/// Keep machine-readable stdout free of progress messages.
pub fn set_quiet(quiet: bool) {
    QUIET.store(quiet, Ordering::Relaxed);
}

pub fn init_color(disabled: bool) {
    let on = !disabled
        && std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && enable_terminal_color();
    COLOR.store(on, Ordering::Relaxed);
}

#[cfg(windows)]
fn enable_terminal_color() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(kind: u32) -> *mut std::ffi::c_void;
        fn GetConsoleMode(handle: *mut std::ffi::c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut std::ffi::c_void, mode: u32) -> i32;
    }
    let mut mode = 0;
    unsafe {
        let handle = GetStdHandle(-11i32 as u32);
        GetConsoleMode(handle, &mut mode) != 0 && SetConsoleMode(handle, mode | 0x4) != 0
    }
}

#[cfg(not(windows))]
fn enable_terminal_color() -> bool {
    true
}

fn paint(code: &str, s: &str) -> String {
    let s = text(s);
    if COLOR.load(Ordering::Relaxed) {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s
    }
}

/// File names and game identity must not inject terminal controls or fake lines.
pub fn text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("    "),
            c if c.is_control() => out.extend(c.escape_default()),
            c => out.push(c),
        }
    }
    out
}

pub fn path(path: &std::path::Path) -> String {
    let value = path.display().to_string();
    if let Some(network) = value.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{network}")
    } else {
        value.strip_prefix(r"\\?\").unwrap_or(&value).to_string()
    }
}

pub fn dim(s: &str) -> String {
    paint("2", s)
}
pub fn bold(s: &str) -> String {
    paint("1", s)
}
pub fn cyan(s: &str) -> String {
    paint("36", s)
}
pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn yellow(s: &str) -> String {
    paint("33", s)
}
pub fn red(s: &str) -> String {
    paint("31", s)
}

pub fn banner(title: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let title = title.as_ref();
    println!("\n  {}", bold(title));
    println!("  {}", dim(&"-".repeat(64)));
}

pub fn section(title: &str) {
    if !QUIET.load(Ordering::Relaxed) {
        println!("\n  {}", bold(title));
    }
}

pub fn choice(key: &str, label: &str, description: &str) {
    if !QUIET.load(Ordering::Relaxed) {
        if description.is_empty() {
            println!("  {} {}", cyan(&format!("[{key}]")), text(label));
            return;
        }
        println!(
            "  {} {:<23} {}",
            cyan(&format!("[{key}]")),
            text(label),
            dim(description)
        );
    }
}

pub fn prompt(label: &str) {
    print!("\n  {} {} ", text(label), cyan(">"));
    flush();
}

pub fn stage(number: usize, total: usize, label: &str) {
    if !QUIET.load(Ordering::Relaxed) {
        println!(
            "\n  {} {}",
            cyan(&format!("[{number}/{total}]")),
            bold(label)
        );
        flush();
    }
}

pub fn bytes(size: u64) -> String {
    if size >= 1024 * 1024 {
        format!("{:.1} MB", size as f64 / (1024.0 * 1024.0))
    } else if size >= 1024 {
        format!("{:.1} KB", size as f64 / 1024.0)
    } else {
        format!("{size} B")
    }
}

pub fn step(msg: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let msg = msg.as_ref();
    println!("  {} {}", cyan(".."), text(msg));
}

pub fn ok(msg: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let msg = msg.as_ref();
    println!("  {} {}", green("OK  "), text(msg));
}

pub fn warn(msg: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let msg = msg.as_ref();
    println!("  {} {}", yellow("WARN"), text(msg));
}

pub fn fail(msg: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let msg = msg.as_ref();
    println!("  {} {}", red("FAIL"), text(msg));
}

pub fn info(msg: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let msg = msg.as_ref();
    println!("  {} {}", dim(".."), text(msg));
}

pub fn kv(key: &str, value: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let value = value.as_ref();
    println!("  {} {}", dim(&format!("{key:<19}")), text(value));
}

pub struct Timer {
    start: Instant,
}

impl Timer {
    pub fn start() -> Timer {
        Timer {
            start: Instant::now(),
        }
    }

    pub fn elapsed(&self) -> String {
        let d = self.start.elapsed();
        if d.as_secs() > 0 {
            format!("{:.2}s", d.as_secs_f64())
        } else {
            format!("{} ms", d.as_millis())
        }
    }
}

pub fn flush() {
    let _ = std::io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_text_cannot_inject_terminal_controls() {
        let rendered = text("Game\x1b[2J\nOK\rname\t\x07");
        assert!(!rendered.chars().any(char::is_control));
        assert!(rendered.contains("\\nOK\\rname"));
        assert_eq!(text("Example Game"), "Example Game");
    }
}
