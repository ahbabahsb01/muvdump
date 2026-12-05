use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "muvdump-cli-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("GameAssembly.dll"), []).unwrap();
        Self(root)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_muvdump"));
        command
            .current_dir(&self.0)
            .env("APPDATA", &self.0)
            .env("MUVD_NO_PAUSE", "1");
        command
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn info_json_contains_one_document_and_never_prompts() {
    let f = Fixture::new();
    let mut metadata = vec![0; 256];
    metadata[..4].copy_from_slice(&0xfab11bafu32.to_le_bytes());
    metadata[4..8].copy_from_slice(&31i32.to_le_bytes());
    std::fs::write(f.0.join("global-metadata.dat"), metadata).unwrap();
    let output = f
        .command()
        .env_remove("MUVD_NO_PAUSE")
        .args(["info", "--json", "--pause", "--game"])
        .arg(&f.0)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = muvdump::json::parse(std::str::from_utf8(&output.stdout).unwrap()).unwrap();
    assert_eq!(json.get("metadataVersion").unwrap().as_i64(), Some(31));
    assert_eq!(json.get("images").unwrap().as_i64(), Some(0));
}

#[test]
fn failed_single_watch_returns_failure_and_does_not_publish_a_checkpoint() {
    let f = Fixture::new();
    std::fs::write(f.0.join("global-metadata.dat"), b"invalid metadata").unwrap();
    let output = f
        .command()
        .args(["watch", "--once", "--game"])
        .arg(&f.0)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("metadata"));
    assert!(!f.0.join("out/sdk/CURRENT.txt").exists());
}

#[test]
fn bad_explicit_path_does_not_silently_dump_another_install() {
    let f = Fixture::new();
    let output = f
        .command()
        .args(["auto", "--game"])
        .arg(f.0.join("missing"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("game folder does not exist"));
    assert!(!f.0.join("out").exists());
}

#[test]
fn interactive_menu_reports_errors_and_returns_to_the_menu() {
    let f = Fixture::new();
    let mut child = f
        .command()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"invalid choice\n0\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FAIL") && stdout.contains("unknown choice"));
    assert!(stdout.matches("Dump + build SDK").count() >= 2);
}
