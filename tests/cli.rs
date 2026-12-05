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

    fn remember(&self, meta: &std::path::Path) {
        let config_dir = self.0.join("muvdump");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.json"),
            format!(
                "{{\"lastGame\":{},\"metadata\":{},\"binary\":{}}}",
                muvdump::json::quote(&self.0.display().to_string()),
                muvdump::json::quote(&meta.display().to_string()),
                muvdump::json::quote(&self.0.join("GameAssembly.dll").display().to_string()),
            ),
        )
        .unwrap();
    }

    fn menu(&self, input: &[u8]) -> std::process::Output {
        let mut child = self
            .command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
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
fn metadata_only_mode_can_read_an_extracted_file_without_a_binary() {
    let f = Fixture::new();
    std::fs::remove_file(f.0.join("GameAssembly.dll")).unwrap();
    let mut metadata = vec![0; 256];
    metadata[..4].copy_from_slice(&0xfab11bafu32.to_le_bytes());
    metadata[4..8].copy_from_slice(&31i32.to_le_bytes());
    let meta_path = f.0.join("extracted.dat");
    std::fs::write(&meta_path, metadata).unwrap();
    let output = f
        .command()
        .args(["info", "--no-reg", "--json", "--meta"])
        .arg(&meta_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = muvdump::json::parse(std::str::from_utf8(&output.stdout).unwrap()).unwrap();
    assert_eq!(json.get("metadataVersion").unwrap().as_i64(), Some(31));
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
    let output = f.menu(b"invalid choice\n0\n");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FAIL") && stdout.contains("unknown choice"));
    assert!(stdout.matches("Build SDK").count() >= 2);
    assert!(!stdout.contains('\x1b'));
}

#[test]
fn workspace_enter_builds_the_selected_pair_and_keeps_failures_visible() {
    let f = Fixture::new();
    let meta = f.0.join("global-metadata.dat");
    std::fs::write(&meta, b"invalid metadata").unwrap();
    f.remember(&meta);
    let output = f.menu(b"\n0\n");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Selected game"));
    assert!(stdout.contains("[1/4] Locate game files"));
    assert!(stdout.contains("FAIL"));
    assert!(stdout.matches("WORKSPACE").count() >= 2);
    assert!(!stdout.contains("Looking for game files..."));
}

#[test]
fn empty_search_returns_to_tools_without_scanning_or_reading_game_files() {
    let f = Fixture::new();
    let output = f.menu(b"3\n3\n\n0\n0\n");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.matches("MUVDUMP  /  TOOLS").count() >= 2);
    assert!(!stdout.contains("Looking for game files..."));
    assert!(!stdout.contains("FAIL"));
}

#[test]
fn menu_watcher_can_stop_and_return_without_terminating_the_application() {
    let f = Fixture::new();
    let meta = f.0.join("global-metadata.dat");
    std::fs::write(&meta, b"invalid metadata").unwrap();
    f.remember(&meta);
    let output = f.menu(b"3\n6\n\n0\n0\n");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Watch stopped"));
    assert!(stdout.matches("MUVDUMP  /  TOOLS").count() >= 2);
    assert!(stdout.matches("WORKSPACE").count() >= 2);
}

#[test]
fn saved_selection_disambiguates_multiple_metadata_files() {
    let f = Fixture::new();
    let mut bytes = vec![0; 256];
    bytes[..4].copy_from_slice(&0xfab11bafu32.to_le_bytes());
    bytes[4..8].copy_from_slice(&31i32.to_le_bytes());
    let metadata_dir = f.0.join("Chosen_Data/il2cpp_data/Metadata");
    std::fs::create_dir_all(&metadata_dir).unwrap();
    let chosen = metadata_dir.join("global-metadata.dat");
    std::fs::write(&chosen, bytes).unwrap();
    std::fs::write(f.0.join("global-metadata.dat"), b"wrong selection").unwrap();
    f.remember(&chosen);
    let output = f.command().args(["info", "--json"]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = muvdump::json::parse(std::str::from_utf8(&output.stdout).unwrap()).unwrap();
    assert_eq!(json.get("metadataVersion").unwrap().as_i64(), Some(31));
}

#[test]
fn old_folder_only_settings_still_select_the_game() {
    let f = Fixture::new();
    let mut bytes = vec![0; 256];
    bytes[..4].copy_from_slice(&0xfab11bafu32.to_le_bytes());
    bytes[4..8].copy_from_slice(&31i32.to_le_bytes());
    std::fs::write(f.0.join("global-metadata.dat"), bytes).unwrap();
    let config_dir = f.0.join("muvdump");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.json"),
        format!(
            "{{\"lastGame\":{}}}",
            muvdump::json::quote(&f.0.display().to_string())
        ),
    )
    .unwrap();
    let output = f.command().args(["info", "--json"]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = muvdump::json::parse(std::str::from_utf8(&output.stdout).unwrap()).unwrap();
    assert_eq!(json.get("metadataVersion").unwrap().as_i64(), Some(31));
}

#[test]
fn changing_output_folder_updates_workspace_without_creating_output() {
    let f = Fixture::new();
    let chosen = f.0.join("My SDK exports");
    let input = format!("3\n7\n\"{}\"\n0\n0\n", chosen.display());
    let output = f.menu(input.as_bytes());
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Output location changed for this session"));
    assert!(stdout.contains(&chosen.join("sdk").display().to_string()));
    assert!(!chosen.exists());
}

#[test]
fn invalid_cli_inputs_fail_before_file_discovery_with_empty_stdout() {
    let f = Fixture::new();
    for args in [
        vec!["search"],
        vec!["find", "bad-address"],
        vec!["schema-diff", "one.json"],
        vec!["auto", "--compile"],
        vec!["watch", "--full"],
        vec!["auto", "--once"],
        vec!["verify", "--no-reg"],
        vec!["info", "--json", "--game", "--no-color"],
        vec!["sdk", "--out", "-h"],
        vec!["info", "--game", "-V"],
    ] {
        let output = f.command().args(&args).output().unwrap();
        assert!(!output.status.success(), "accepted {args:?}");
        assert!(output.stdout.is_empty(), "unexpected stdout for {args:?}");
        assert!(!output.stderr.is_empty());
    }
    assert!(!f.0.join("out").exists());
}

#[test]
fn command_names_take_priority_over_matching_directories() {
    let f = Fixture::new();
    std::fs::create_dir_all(f.0.join("sdk")).unwrap();
    let mut bytes = vec![0; 256];
    bytes[..4].copy_from_slice(&0xfab11bafu32.to_le_bytes());
    bytes[4..8].copy_from_slice(&31i32.to_le_bytes());
    let meta = f.0.join("global-metadata.dat");
    std::fs::write(&meta, bytes).unwrap();
    let out = f.0.join("generated");
    let output = f
        .command()
        .args(["sdk", "--no-reg", "--meta"])
        .arg(meta)
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out.join("sdk/schema.json").is_file());
    assert!(!f.0.join("sdk/sdk").exists());
}

#[test]
fn pasted_multi_metadata_folder_offers_a_numbered_pair_selection() {
    let f = Fixture::new();
    let standard = f.0.join("Chosen_Data").join("il2cpp_data").join("Metadata");
    std::fs::create_dir_all(&standard).unwrap();
    std::fs::write(standard.join("global-metadata.dat"), []).unwrap();
    std::fs::write(f.0.join("global-metadata.dat"), []).unwrap();
    let input = format!("2\n{}\n1\n0\n", f.0.display());
    let output = f.menu(input.as_bytes());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("This folder contains multiple metadata files"));
    let canonical_metadata = standard.join("global-metadata.dat").canonicalize().unwrap();
    assert!(
        stdout.contains(&muvdump::ui::path(&canonical_metadata)),
        "{stdout}"
    );
    assert!(stdout.contains("Game selected. Build SDK will check file compatibility"));
    assert!(!stdout.contains("use --meta to choose one"));
}
