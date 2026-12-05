//! Tiny console UI helpers: banner, step lines, keys/values and timing.
//! Colors are emitted only when stdout is a real terminal.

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
    let on = !disabled && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    COLOR.store(on, Ordering::Relaxed);
}

fn paint(code: &str, s: &str) -> String {
    if COLOR.load(Ordering::Relaxed) {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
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
    let line = "=".repeat(60);
    println!("{}", cyan(&line));
    println!("{}", cyan(&format!("  {title}")));
    println!("{}", cyan(&line));
}

pub fn step(msg: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let msg = msg.as_ref();
    println!("{} {}", cyan("::"), msg);
}

pub fn ok(msg: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let msg = msg.as_ref();
    println!("  {} {}", green("OK  "), msg);
}

pub fn warn(msg: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let msg = msg.as_ref();
    println!("  {} {}", yellow("WARN"), msg);
}

pub fn fail(msg: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let msg = msg.as_ref();
    println!("  {} {}", red("FAIL"), msg);
}

pub fn info(msg: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let msg = msg.as_ref();
    println!("  {} {}", dim(".."), msg);
}

pub fn kv(key: &str, value: impl AsRef<str>) {
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let value = value.as_ref();
    println!("   {:<22} {}", dim(key), value);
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
