use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use muvdump::buildinfo::{self, BuildInfo};
use muvdump::config;
use muvdump::diff;
use muvdump::locate;
use muvdump::metadata::Metadata;
use muvdump::output::{dump_cs, search, summary};
use muvdump::pe::PeImage;
use muvdump::registrations::{probe_metadata_counts, Registrations};
use muvdump::sdk;
use muvdump::types::TypeRegistry;
use muvdump::ui;

const USAGE: &str = r#"muvdump - IL2CPP auto-dumper and SDK generator

USAGE:
  muvdump auto    [options]            detect game files and build the core SDK
  muvdump sdk     [options]            write SDK (offsets.cs, offsets.hpp, schema.json, dump.cs)
  muvdump dump    [options]            write only the dump.cs listing
  muvdump search  <query> [options]    find a type/field/method with offset or RVA
  muvdump info    [options]            metadata summary
  muvdump strings [options]            write stringliterals.json
  muvdump addresses [options]          write addresses.json + addresses.h (Type::Method -> RVA/VA)
  muvdump cs      [options]            write C# stub SDK (out/cs/<Image>.cs)
  muvdump re      [options]            write RE export (script.json, ida.py, ghidra.py, il2cpp.h)
  muvdump find    <addr>               reverse-lookup a method by RVA/VA
  muvdump verify  [options]            check the DLL+metadata pair (exit 0/1, --json)
  muvdump locate  [options]            find game installs and pick one (saved to config)
  muvdump hooks   [--only A,B] [options]  Harmony-ready method RVA list
  muvdump dummydll [--compile]            browsing-only .NET skeletons (optional dotnet build)
  muvdump schema-diff <old.json> <new.json>   offline diff of two schema.json
  muvdump watch   [options]            watch the game files; auto-regenerate on change
  muvdump diff    --old <DIR> --new <DIR>   compare two game builds
  muvdump --version
  muvdump <GAME_FOLDER>               drag a game folder onto the exe to dump it

OPTIONS:
  --game <DIR>     game folder (standard <name>_Data layout or loose files)
  --meta <FILE>    explicit global-metadata.dat
  --asm  <FILE>    explicit GameAssembly.dll
  --out  <DIR>     output folder (default: out)
  --full           sdk/auto: also write strings, addresses, C# stubs and RE export
  --only <A,B>     diff/hooks: restrict to matching type names
  --json           verify/diff/info: emit only JSON on stdout
  --old <DIR>      diff: old game folder
  --new <DIR>      diff: new game folder
  --interval <SEC> watch: poll interval in seconds (default 5)
  --once           watch: run one pass then exit
  --latest-only    watch: overwrite out/sdk instead of one folder per build
  --compile        dummydll: build browsing DLLs (.NET SDK + NuGet required)
  --no-reg         metadata only (skip binary, no offsets/RVAs)
  --no-color       disable colored output
  --pause          wait for Enter before exiting
  --no-pause       exit without waiting (overrides --pause)

Running with no arguments opens the SDK workspace.
"#;

const COMMANDS: &[&str] = &[
    "auto",
    "sdk",
    "dump",
    "search",
    "info",
    "strings",
    "addresses",
    "cs",
    "re",
    "find",
    "verify",
    "locate",
    "hooks",
    "dummydll",
    "schema-diff",
    "watch",
    "diff",
];

#[derive(Default)]
struct Opts {
    cmd: String,
    game: Option<PathBuf>,
    meta: Option<PathBuf>,
    asm: Option<PathBuf>,
    out: PathBuf,
    old: Option<PathBuf>,
    new: Option<PathBuf>,
    interval: u64,
    once: bool,
    latest_only: bool,
    compile: bool,
    full: bool,
    json: bool,
    only: Vec<String>,
    no_reg: bool,
    query: Vec<String>,
    interactive: bool,
}

fn option_value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .filter(|value| {
            !value.is_empty() && !value.starts_with("--") && !matches!(*value, "-h" | "-V")
        })
        .ok_or_else(|| format!("{flag} needs a value"))
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        out: PathBuf::from("out"),
        interval: 5,
        ..Default::default()
    };
    let mut i = 0;
    if let Some(first) = args.first() {
        if !first.starts_with('-') {
            if !COMMANDS.contains(&first.as_str()) && Path::new(first).is_dir() {
                o.cmd = "auto".into();
                o.game = Some(PathBuf::from(first));
                o.out = menu_opts("auto").out;
            } else {
                o.cmd = first.clone();
            }
            i = 1;
        }
    }
    if o.cmd.is_empty() {
        o.cmd = "auto".into();
    }
    while i < args.len() {
        match args[i].as_str() {
            "--game" => {
                o.game = Some(PathBuf::from(option_value(args, &mut i, "--game")?));
            }
            "--meta" => {
                o.meta = Some(PathBuf::from(option_value(args, &mut i, "--meta")?));
            }
            "--asm" => {
                o.asm = Some(PathBuf::from(option_value(args, &mut i, "--asm")?));
            }
            "--out" => {
                o.out = PathBuf::from(option_value(args, &mut i, "--out")?);
            }
            "--old" => {
                o.old = Some(PathBuf::from(option_value(args, &mut i, "--old")?));
            }
            "--new" => {
                o.new = Some(PathBuf::from(option_value(args, &mut i, "--new")?));
            }
            "--interval" => {
                if o.cmd != "watch" {
                    return Err("--interval is only available for watch".into());
                }
                o.interval = option_value(args, &mut i, "--interval")?
                    .parse()
                    .map_err(|_| "--interval must be a number of seconds")?;
            }
            "--once" => o.once = true,
            "--latest-only" => o.latest_only = true,
            "--compile" => o.compile = true,
            "--pause" | "--no-pause" => {}
            "--full" => o.full = true,
            "--json" => o.json = true,
            "--only" => {
                let v = option_value(args, &mut i, "--only")?;
                for part in v.split(',') {
                    let p = part.trim();
                    if !p.is_empty() {
                        o.only.push(p.to_string());
                    }
                }
            }
            "--no-reg" => o.no_reg = true,
            "--no-color" => {}
            "-V" | "--version" => {
                println!("muvdump {}", buildinfo::TOOL_VERSION);
                std::process::exit(0);
            }
            "-h" | "--help" => return Err(String::new()),
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => o.query.push(other.to_string()),
        }
        i += 1;
    }
    if !COMMANDS.contains(&o.cmd.as_str()) {
        return Err(format!(
            "unknown command '{}'; run --help for available commands",
            o.cmd
        ));
    }
    if o.json && !matches!(o.cmd.as_str(), "info" | "verify" | "diff") {
        return Err("--json is supported by info, verify and diff".into());
    }
    if o.interval == 0 {
        return Err("--interval must be at least 1 second".into());
    }
    if o.full && !matches!(o.cmd.as_str(), "auto" | "sdk") {
        return Err("--full is only available for auto and sdk".into());
    }
    if o.compile && o.cmd != "dummydll" {
        return Err("--compile is only available for dummydll".into());
    }
    if (o.once || o.latest_only) && o.cmd != "watch" {
        return Err("--once and --latest-only are only available for watch".into());
    }
    if (o.old.is_some() || o.new.is_some()) && o.cmd != "diff" {
        return Err("--old and --new are only available for diff".into());
    }
    if o.no_reg
        && matches!(
            o.cmd.as_str(),
            "verify" | "addresses" | "re" | "find" | "hooks" | "watch" | "diff" | "locate"
        )
    {
        return Err(format!(
            "{} requires the game binary; remove --no-reg",
            o.cmd
        ));
    }
    match o.cmd.as_str() {
        "search" if o.query.join(" ").trim().is_empty() => {
            return Err("search needs a type, field or method name".into());
        }
        "find" if o.query.len() != 1 || parse_addr(&o.query[0]).is_none() => {
            return Err("find needs one hex or decimal address, for example 0x1234".into());
        }
        "schema-diff" if o.query.len() != 2 => {
            return Err("schema-diff needs exactly <old.json> <new.json>".into());
        }
        "diff" if o.old.is_none() || o.new.is_none() => {
            return Err("diff needs --old <DIR> and --new <DIR>".into());
        }
        "search" | "find" | "schema-diff" => {}
        _ if !o.query.is_empty() => {
            return Err(format!("unexpected argument for {}: {}", o.cmd, o.query[0]));
        }
        _ => {}
    }
    Ok(o)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ui::init_color(args.iter().any(|a| a == "--no-color"));

    // No arguments (e.g. double-click): show an interactive menu.
    if args.is_empty() {
        let code = match run_menu() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("\n{} {}", ui::red("error:"), ui::text(&e));
                ExitCode::FAILURE
            }
        };
        maybe_pause(&args);
        return code;
    }

    let opts = match parse(&args) {
        Ok(o) => o,
        Err(e) => {
            if e.is_empty() {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            eprintln!("{} {}", ui::red("error:"), ui::text(&e));
            eprintln!("Run muvdump --help for commands and options.");
            return ExitCode::FAILURE;
        }
    };

    ui::set_quiet(opts.json);

    let result = run_command(opts);
    let code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("\n{} {}", ui::red("error:"), ui::text(&e));
            ExitCode::FAILURE
        }
    };
    maybe_pause(&args);
    code
}

fn run_command(opts: Opts) -> Result<(), String> {
    match opts.cmd.as_str() {
        "watch" => run_watch(opts),
        "diff" => run_diff(opts),
        "verify" => run_verify(opts),
        "schema-diff" => run_schema_diff(opts),
        "locate" => run_locate(opts),
        _ => run_once(opts),
    }
}

fn read_line() -> Option<String> {
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    match std::io::stdin().read_line(&mut s) {
        Ok(0) => None,
        Ok(_) => Some(s.trim().to_string()),
        Err(_) => None,
    }
}

fn maybe_pause(args: &[String]) {
    let folder_launch =
        args.len() == 1 && Path::new(&args[0]).is_dir() && std::io::stdin().is_terminal();
    let forced = folder_launch || args.iter().any(|a| a == "--pause");
    let suppressed = args.iter().any(|a| a == "--no-pause")
        || args.iter().any(|a| a == "--json")
        || std::env::var_os("MUVD_NO_PAUSE").is_some();
    if !forced || suppressed {
        return;
    }
    print!("\n{}", ui::dim("Press Enter to exit..."));
    let _ = read_line();
}

fn menu_opts(cmd: &str) -> Opts {
    Opts {
        cmd: cmd.to_string(),
        out: std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|p| p.join("out")))
            .unwrap_or_else(|| PathBuf::from("out")),
        interval: 5,
        interactive: true,
        ..Default::default()
    }
}

struct Workspace {
    paths: Option<locate::Paths>,
    out: PathBuf,
    notice: Option<(bool, String)>,
}

impl Workspace {
    fn options(&self, command: &str) -> Opts {
        let mut opts = menu_opts(command);
        opts.out = self.out.clone();
        if let Some(paths) = &self.paths {
            opts.game = Some(paths.root.clone());
            opts.meta = Some(paths.meta.clone());
            opts.asm = Some(paths.asm.clone());
        }
        opts
    }

    fn show(&self) {
        ui::banner(format!("MUVDUMP  /  {}", buildinfo::TOOL_VERSION));
        ui::info("Build an IL2CPP SDK from your installed game files.");
        if let Some(paths) = &self.paths {
            let identity = locate::game_info(paths);
            ui::kv(
                "Selected game",
                identity.product.as_deref().unwrap_or("Name unavailable"),
            );
            ui::kv("Game folder", ui::path(&paths.root));
            if let Some(version) = identity.unity_version {
                ui::kv("Unity", version);
            }
        } else {
            ui::kv(
                "Selected game",
                "Not selected - Build SDK will scan for games",
            );
        }
        ui::kv("Save results to", ui::path(&self.out.join("sdk")));
        if let Some((success, message)) = &self.notice {
            println!();
            if *success {
                ui::ok(message);
            } else {
                ui::fail(message);
                ui::info(recovery_hint(message));
            }
        }
        ui::section("WORKSPACE");
        ui::choice("1", "Build SDK", "Offsets, schema and dump.cs");
        ui::choice("2", "Choose game folder", "Scan or paste a folder path");
        ui::choice("3", "Tools & full export", "Verify, search, watch and more");
        ui::choice("4", "Open results", "Open the current output folder");
        ui::choice("0", "Exit", "");
        ui::prompt("Choose an action [Enter = Build SDK]");
    }

    fn run(
        &mut self,
        command: &str,
        query: Vec<String>,
        full: bool,
    ) -> Result<Option<String>, String> {
        if self.paths.is_none() {
            ui::step("Looking for game files...");
            let mut candidates = locate::candidates();
            self.paths = if candidates.len() == 1 {
                candidates.pop()
            } else {
                pick_paths(&candidates)?
            };
        }
        if self.paths.is_none() {
            return Ok(None);
        }
        let mut opts = self.options(command);
        opts.query = query;
        opts.full = full;
        if matches!(command, "auto" | "sdk") && opts.out.join("sdk").exists() {
            ui::info("Existing generated SDK files in this output folder will be replaced.");
        }
        run_command(opts)?;
        Ok(Some(
            match command {
                "auto" | "sdk" if full => "Full export is ready. Open results to view the files.",
                "auto" | "sdk" => "SDK is ready. Open results to view the files.",
                "verify" => "Game files are structurally compatible.",
                "watch" => "Watch stopped. You can build again or choose another game.",
                _ => "Finished. Results are shown above.",
            }
            .into(),
        ))
    }

    fn feedback(&mut self, result: Result<Option<String>, String>) {
        match result {
            Ok(Some(message)) => self.notice = Some((true, message)),
            Ok(None) => {}
            Err(error) => self.notice = Some((false, error)),
        }
    }
}

fn recovery_hint(error: &str) -> &'static str {
    let error = error.to_lowercase();
    if error.contains("choose a listed tool") {
        "Enter a listed number, or 0 to return to the workspace."
    } else if error.contains("unknown choice") {
        "Enter a listed number. Enter builds the SDK; 0 exits."
    } else if error.contains("no output") {
        "Build an SDK first, then open the results."
    } else if error.contains("invalid address") {
        "Use an address such as 0x1234 or 4660. Enter cancels the address prompt."
    } else if error.contains("changed while reading") {
        "Wait for the game update to finish, then retry."
    } else if error.contains("supports v31") || error.contains("supports metadata v31") {
        "This build supports metadata v31 on Windows x64."
    } else if error.contains("denied") || error.contains("permission") {
        "Choose a writable output folder in Tools and close programs locking its files."
    } else if error.contains("registration") || error.contains("verification failed") {
        "Use GameAssembly.dll and metadata from the same installation. Try Tools > Verify game files."
    } else if error.contains("output") || error.contains("manifest") {
        "Choose a fresh output folder in Tools. Preserve any generated files you have edited."
    } else {
        "Check the selected folder. Choose game folder to select another installation."
    }
}

fn run_menu() -> Result<(), String> {
    let mut workspace = Workspace {
        paths: config::last_paths(),
        out: menu_opts("auto").out,
        notice: None,
    };
    loop {
        workspace.show();
        let Some(choice) = read_line() else { break };
        let result = match choice.to_ascii_lowercase().as_str() {
            "1" | "" => workspace.run("auto", Vec::new(), false),
            "2" => {
                ui::section("CHOOSE GAME FOLDER");
                ui::step("Scanning common folders and Steam libraries...");
                match pick_paths(&locate::candidates())? {
                    Some(paths) => {
                        workspace.paths = Some(paths);
                        Ok(Some(
                            "Game selected. Build SDK will check file compatibility.".into(),
                        ))
                    }
                    None => Ok(None),
                }
            }
            "3" => {
                run_tools(&mut workspace)?;
                continue;
            }
            "4" => {
                open_output(&workspace.out.join("sdk")).map(|_| Some("SDK folder opened.".into()))
            }
            "0" | "q" | "exit" => break,
            other => Err(format!("unknown choice '{other}'; choose 1, 2, 3, 4 or 0")),
        };
        workspace.feedback(result);
    }
    Ok(())
}

fn run_tools(workspace: &mut Workspace) -> Result<(), String> {
    loop {
        ui::banner("MUVDUMP  /  TOOLS");
        ui::kv("SDK folder", ui::path(&workspace.out.join("sdk")));
        println!();
        ui::choice(
            "1",
            "Full export",
            "SDK + strings, stubs, hooks and RE helpers",
        );
        ui::choice(
            "2",
            "Verify game files",
            "Check DLL + metadata compatibility",
        );
        ui::choice("3", "Search names", "Find a type, field or method");
        ui::choice("4", "Find by address", "Look up a method RVA or VA");
        ui::choice("5", "Game details", "Detected versions and metadata counts");
        ui::choice(
            "6",
            "Watch for updates",
            "Keep SDK snapshots; Enter stops the watcher",
        );
        ui::choice(
            "7",
            "Change output folder",
            "Choose where new results are saved",
        );
        ui::choice("0", "Back to workspace", "");
        ui::prompt("Choose a tool [Enter = Back]");
        let Some(choice) = read_line() else {
            return Ok(());
        };
        let result = match choice.to_ascii_lowercase().as_str() {
            "1" => workspace.run("auto", Vec::new(), true),
            "2" => workspace.run("verify", Vec::new(), false),
            "3" | "4" => {
                let address = choice == "4";
                ui::info(if address {
                    "Use hex (0x1234) or decimal. Enter cancels."
                } else {
                    "Enter a type, field or method name, for example Player or CurrentHp. Enter cancels."
                });
                ui::prompt(if address { "Address" } else { "Search" });
                let Some(query) = read_line().filter(|q| !q.is_empty()) else {
                    continue;
                };
                if address && parse_addr(&query).is_none() {
                    Err("Invalid address. Use hex (0x1234) or a decimal number.".into())
                } else {
                    workspace.run(if address { "find" } else { "search" }, vec![query], false)
                }
            }
            "5" => workspace.run("info", Vec::new(), false),
            "6" => workspace.run("watch", Vec::new(), false),
            "7" => {
                ui::info(
                    "SDK files go in sdk/ inside this folder. Enter keeps the current location.",
                );
                ui::prompt("Output folder");
                let Some(input) = read_line().filter(|s| !s.is_empty()) else {
                    continue;
                };
                let path = PathBuf::from(input.trim_matches('"'));
                if path.is_file() {
                    Err("Output location is a file. Choose a folder instead.".into())
                } else {
                    workspace.out = if path.is_absolute() {
                        path
                    } else {
                        std::env::current_dir()
                            .map_err(|e| format!("resolve output folder: {e}"))?
                            .join(path)
                    };
                    Ok(Some("Output location changed for this session.".into()))
                }
            }
            "0" | "" | "q" | "back" => return Ok(()),
            other => Err(format!("unknown choice '{other}'; choose a listed tool")),
        };
        workspace.feedback(result);
        if let Some((success, message)) = &workspace.notice {
            if *success {
                ui::ok(message);
            } else {
                ui::fail(message);
                ui::info(recovery_hint(message));
            }
        }
    }
}

fn resolve_paths(opts: &Opts) -> Result<locate::Paths, String> {
    if opts.game.is_some() || opts.meta.is_some() || opts.asm.is_some() {
        if opts.no_reg && opts.asm.is_none() {
            return locate::resolve_metadata(opts.game.as_deref(), opts.meta.as_deref());
        }
        return locate::resolve_explicit(
            opts.game.as_deref(),
            opts.meta.as_deref(),
            opts.asm.as_deref(),
        );
    }
    if let Some(paths) = config::last_paths() {
        return Ok(paths);
    }
    let mut candidates = locate::candidates();
    if candidates.len() == 1 {
        return Ok(candidates.pop().unwrap());
    }
    let interactive = opts.interactive || (!opts.json && std::io::stdin().is_terminal());
    if interactive {
        return pick_paths(&candidates)?.ok_or_else(|| "game selection cancelled".into());
    }
    if candidates.is_empty() {
        Err("no IL2CPP game files found; place the exe in the game folder or use --game <folder> (or --meta <file> --asm <file>)".into())
    } else {
        Err(format!("{} candidate pairs found; choose with --game <folder> or --meta <file> --asm <file>:\n{}", candidates.len(), candidates.iter().map(|p| format!("  {}\n    {}", p.root.display(), p.meta.display())).collect::<Vec<_>>().join("\n")))
    }
}

fn remember_paths(paths: &locate::Paths) {
    if let Err(error) = config::save_paths(paths) {
        ui::warn(format!("could not remember game files: {error}"));
    }
}

fn show_identity(paths: &locate::Paths) {
    let info = locate::game_info(paths);
    if let Some(product) = info.product {
        ui::kv("game", product);
    }
    if let Some(company) = info.company {
        ui::kv("developer", company);
    }
    ui::kv(
        "Unity version",
        info.unity_version
            .as_deref()
            .unwrap_or("not available in these files"),
    );
}

fn pick_paths(candidates: &[locate::Paths]) -> Result<Option<locate::Paths>, String> {
    let mut candidates = candidates.to_vec();
    'choose: loop {
        if candidates.is_empty() {
            ui::info("No game found in common folders. Paste your game folder below.");
        } else {
            ui::info("Choose a game. File compatibility is checked when you build or verify.");
            for (i, paths) in candidates.iter().enumerate() {
                let info = locate::game_info(paths);
                ui::choice(
                    &(i + 1).to_string(),
                    info.product.as_deref().unwrap_or("IL2CPP file pair"),
                    info.unity_version.as_deref().unwrap_or(""),
                );
                ui::info(ui::path(&paths.root));
                if candidates.iter().filter(|p| p.root == paths.root).count() > 1 {
                    ui::kv("Metadata", ui::path(&paths.meta));
                }
            }
        }
        loop {
            ui::prompt("Number or game folder [Enter = Cancel]");
            let Some(input) = read_line() else {
                return Ok(None);
            };
            let input = input.trim_matches('"');
            if input.is_empty() || input == "0" || input.eq_ignore_ascii_case("q") {
                return Ok(None);
            }
            if let Ok(number) = input.parse::<usize>() {
                if let Some(paths) = number.checked_sub(1).and_then(|i| candidates.get(i)) {
                    return Ok(Some(paths.clone()));
                }
                ui::warn(
                    "That number is not listed. Choose a number above or paste a folder path.",
                );
                continue;
            }
            let found = locate::resolve_all(Path::new(input));
            if found.len() > 1 {
                candidates = found;
                ui::info("This folder contains multiple metadata files. Choose the pair below.");
                continue 'choose;
            }
            if let Some(paths) = found.into_iter().next() {
                return Ok(Some(paths));
            }
            match locate::resolve_explicit(Some(Path::new(input)), None, None) {
                Ok(paths) => return Ok(Some(paths)),
                Err(error) => {
                    ui::fail(error);
                    ui::info("Choose the game folder containing GameAssembly.dll, not the launcher. Enter cancels.");
                }
            }
        }
    }
}

fn open_output(path: &Path) -> Result<(), String> {
    if !path.is_dir() {
        return Err("no output folder yet; build an SDK first".into());
    }
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(path)
            .spawn()
            .map_err(|e| format!("open output folder: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        ui::info(path.display().to_string());
        Ok(())
    }
}

fn load_registrations(asm: &Path, meta: &Metadata) -> Result<Registrations, String> {
    let pe = PeImage::load(asm)?;
    Registrations::discover(&pe, meta).map_err(|e| format!("registration discovery failed: {e}"))
}

fn run_once(opts: Opts) -> Result<(), String> {
    if opts.json && opts.cmd == "info" {
        let paths = resolve_paths(&opts)?;
        let meta = Metadata::load(&paths.meta)?;
        let info = locate::game_info(&paths);
        println!("{{\"game\":{},\"unityVersion\":{},\"metadataVersion\":{},\"images\":{},\"typeDefinitions\":{},\"methods\":{},\"fields\":{},\"parameters\":{},\"properties\":{},\"events\":{},\"stringLiterals\":{}}}",
            info.product.as_deref().map(muvdump::json::quote).unwrap_or_else(|| "null".into()),
            info.unity_version.as_deref().map(muvdump::json::quote).unwrap_or_else(|| "null".into()),
            meta.version, meta.image_defs.len(), meta.type_defs.len(), meta.method_defs.len(), meta.field_defs.len(), meta.parameter_defs.len(), meta.property_defs.len(), meta.event_defs.len(), meta.string_literals.len());
        return Ok(());
    }
    let timer = ui::Timer::start();
    ui::banner(match opts.cmd.as_str() {
        "auto" | "sdk" if opts.full => "MUVDUMP  /  FULL EXPORT",
        "auto" | "sdk" => "MUVDUMP  /  BUILD SDK",
        "search" => "MUVDUMP  /  SEARCH",
        "find" => "MUVDUMP  /  ADDRESS LOOKUP",
        "info" => "MUVDUMP  /  GAME DETAILS",
        _ => "MUVDUMP  /  EXPORT",
    });
    ui::flush();

    let stages = if opts.cmd == "info" {
        2
    } else if opts.cmd == "search" {
        3
    } else {
        4
    };
    ui::stage(1, stages, "Locate game files");
    let paths = resolve_paths(&opts)?;
    let before = quick_fingerprint(&paths);
    if opts.interactive {
        ui::kv("Game folder", ui::path(&paths.root));
    } else {
        ui::kv("metadata", &paths.meta.display().to_string());
        ui::kv("binary", &paths.asm.display().to_string());
    }
    show_identity(&paths);

    ui::stage(2, stages, "Read metadata");
    let meta = Metadata::load(&paths.meta)?;
    ui::ok(format!(
        "metadata v{}, {} images, {} types, {} methods",
        meta.version,
        meta.image_defs.len(),
        meta.type_defs.len(),
        meta.method_defs.len()
    ));

    match opts.cmd.as_str() {
        "info" => {
            println!();
            summary(&meta)?;
            return Ok(());
        }
        "search" => {
            ui::stage(3, stages, "Search names");
            let regs = if opts.no_reg {
                None
            } else {
                Some(load_registrations(&paths.asm, &meta)?)
            };
            let registry = TypeRegistry::build(&meta, regs.as_ref());
            return search(&meta, &registry, &opts.query.join(" "));
        }
        "dump" | "sdk" | "auto" | "strings" | "addresses" | "cs" | "re" | "find" | "hooks"
        | "dummydll" => {}
        other => return Err(format!("unknown command '{other}'")),
    }

    let mut regs_holder: Option<Registrations> = None;
    ui::stage(
        3,
        stages,
        if opts.no_reg {
            "Prepare metadata-only output"
        } else {
            "Check file compatibility"
        },
    );
    if !opts.no_reg {
        let pe = PeImage::load(&paths.asm)?;
        if !opts.interactive {
            ui::kv("image base", &format!("{:#x}", pe.image_base));
        }
        if let Some(mc) = probe_metadata_counts(&pe).filter(|_| !opts.interactive) {
            let same = mc.type_definitions == meta.type_defs.len() as u64;
            ui::kv(
                "type defs (dll/meta)",
                &format!("{} / {}", mc.type_definitions, meta.type_defs.len()),
            );
            if same {
                ui::info("type counts agree; checking registration structure next (counts alone are not proof of the same build)");
            } else {
                ui::warn("Type-count probe disagrees; checking the registration structure before exporting.");
            }
        }

        let regs = Registrations::discover(&pe, &meta)
            .map_err(|e| format!("registration discovery failed: {e}"))?;
        ui::ok("File structures are compatible. Exact build identity is not proven.");
        remember_paths(&paths);
        ui::kv("modules", regs.module_method_counts.len().to_string());
        if !opts.interactive {
            ui::kv(
                "code registration",
                &format!("{:#x}", regs.code_registration_va),
            );
            ui::kv(
                "metadata registration",
                &format!("{:#x}", regs.metadata_registration_va),
            );
            ui::kv("method pointers", &regs.method_pointers.len().to_string());
        }
        regs_holder = Some(regs);
    } else {
        ui::warn("running without binary (--no-reg): no offsets or RVAs");
    }

    let registry = TypeRegistry::build(&meta, regs_holder.as_ref());
    if quick_fingerprint(&paths) != before {
        return Err(
            "game files changed while reading; wait for the update to finish and retry".into(),
        );
    }

    ui::stage(
        4,
        stages,
        if opts.cmd == "find" {
            "Find method address"
        } else {
            "Write output files"
        },
    );
    match opts.cmd.as_str() {
        "dump" => {
            ui::step("writing dump.cs");
            std::fs::create_dir_all(&opts.out).map_err(|e| format!("create out dir: {e}"))?;
            let path = opts.out.join("dump.cs");
            dump_cs(&meta, &registry, &path)?;
            ui::ok(format!("{} ({} bytes)", path.display(), file_len(&path)));
        }
        "sdk" | "auto" => {
            let sdk_dir = opts.out.join("sdk");
            let build = if regs_holder.is_some() {
                Some(buildinfo::compute(
                    &meta,
                    &paths.meta,
                    &paths.asm,
                    regs_holder.as_ref(),
                )?)
            } else {
                None
            };
            if let Some(b) = &build {
                ui::kv("build id", &b.build_id);
                ui::kv("build time", buildinfo::timestamp_utc(b.pe_timestamp));
            }
            ui::step("writing SDK");
            let mut stats = sdk::write_sdk(
                &meta,
                &registry,
                &sdk_dir,
                if opts.full { None } else { build.as_ref() },
            )?;
            ui::ok(format!(
                "{} field offsets across {} types, {} methods",
                stats.field_offsets, stats.con_types, stats.methods
            ));
            if opts.full {
                ui::step("Writing strings, C# stubs, addresses, hooks and RE helpers...");
                extra_exports(&meta, &registry, regs_holder.as_ref(), &sdk_dir, &opts.only)?;
                if let Some(build) = &build {
                    let bytes = sdk::write_build_info(&sdk_dir, build)?;
                    stats.files.push(("build.json".into(), bytes));
                }
            }
            ui::section("SDK READY");
            ui::kv("Saved to", ui::path(&sdk_dir));
            for (name, bytes) in &stats.files {
                ui::kv(name, ui::bytes(*bytes));
            }
            ui::info("offsets.cs / offsets.hpp: constants; schema.json: structured data; dump.cs: readable listing.");
        }
        "strings" => {
            std::fs::create_dir_all(&opts.out).map_err(|e| format!("create out dir: {e}"))?;
            let path = opts.out.join("stringliterals.json");
            let n = muvdump::export::write_string_literals(&meta, &path)?;
            ui::ok(format!("{} ({n} literals)", path.display()));
        }
        "addresses" => {
            let regs = regs_holder
                .as_ref()
                .ok_or("addresses needs the binary (not --no-reg)")?;
            std::fs::create_dir_all(&opts.out).map_err(|e| format!("create out dir: {e}"))?;
            let entries = muvdump::export::collect_addresses(&meta, &registry, regs);
            let json = opts.out.join("addresses.json");
            let h = opts.out.join("addresses.h");
            muvdump::export::write_addresses_json(&entries, &json)?;
            muvdump::export::write_addresses_h(&entries, &h)?;
            ui::ok(format!(
                "{} entries -> {} , {}",
                entries.len(),
                json.display(),
                h.display()
            ));
        }
        "cs" => {
            let dir = opts.out.join("cs");
            ui::step("writing C# stubs");
            let (files, bytes) = muvdump::export::write_cs_stubs(&meta, &registry, &dir)?;
            ui::ok(format!("{files} files, {bytes} bytes -> {}", dir.display()));
        }
        "hooks" => {
            let regs = regs_holder
                .as_ref()
                .ok_or("hooks needs the binary (not --no-reg)")?;
            let only = &opts.only;
            let dir = opts.out.join("hooks");
            ui::step("writing hook targets");
            let (count, cs, h, js) =
                muvdump::export::write_hooks(&meta, &registry, regs, only, &dir)?;
            ui::ok(format!(
                "{count} methods (only: {}) -> {}",
                if only.is_empty() {
                    "all types".into()
                } else {
                    only.join(", ")
                },
                dir.display()
            ));
            ui::kv("hooks.cs", &format!("{cs} B"));
            ui::kv("hooks.h", &format!("{h} B"));
            ui::kv("hooks.json", &format!("{js} B"));
        }
        "dummydll" => {
            let dir = opts.out.join("dummydll");
            ui::warn("DummyDll output is a lossy browsing skeleton, not a plugin reference or Il2CppInterop input");
            ui::step("writing DummyDll builder");
            std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            muvdump::export::write_dummydll_builder(&dir)?;
            sdk::write_schema_json_only(&meta, &registry, &dir.join("schema.json"))?;
            ui::ok(format!("builder + schema.json -> {}", dir.display()));
            if opts.compile {
                ui::step("building DummyDll (dotnet + Mono.Cecil)");
                compile_dummydll(&dir)?;
            } else {
                ui::info("run with --compile to build (needs .NET SDK + NuGet)");
            }
        }
        "re" => {
            let regs = regs_holder
                .as_ref()
                .ok_or("re needs the binary (not --no-reg)")?;
            let dir = opts.out.join("re");
            ui::step("writing RE export");
            let (s, i, g, h) = re_export(&meta, &registry, regs, &dir)?;
            ui::ok(format!(
                "script.json {s} B, il2cpp.h {h} B -> {}",
                dir.display()
            ));
            ui::kv("ida.py", &format!("{} B", i));
            ui::kv("ghidra.py", &format!("{} B", g));
        }
        "find" => {
            let regs = regs_holder
                .as_ref()
                .ok_or("find needs the binary (not --no-reg)")?;
            let q = opts.query.join(" ").trim().to_string();
            let addr = parse_addr(&q)
                .ok_or_else(|| format!("'find' needs a hex/decimal address, got '{q}'"))?;
            let hits = muvdump::export::find_by_address(&meta, regs, addr);
            if hits.is_empty() {
                ui::warn(format!("no method at {addr:#x}"));
            } else {
                println!("  {} hit(s) at {addr:#x}:", hits.len());
                for h in hits.iter().take(50) {
                    println!("    {}", ui::text(h));
                }
            }
        }
        _ => unreachable!(),
    }

    println!();
    ui::kv("done in", timer.elapsed());
    Ok(())
}

fn file_len(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

fn parse_addr(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    if t.chars()
        .any(|c| c.is_ascii_hexdigit() && c.is_ascii_alphabetic())
    {
        return u64::from_str_radix(t, 16).ok();
    }
    t.parse::<u64>().ok()
}

fn re_export(
    meta: &Metadata,
    registry: &TypeRegistry,
    regs: &Registrations,
    dir: &Path,
) -> Result<(u64, u64, u64, u64), String> {
    ui::warn("RE struct declarations are reference-only, not ABI-correct memory layouts; use offsets.hpp for native offsets");
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let script = dir.join("script.json");
    let s = muvdump::export::write_script_json(meta, registry, regs, &script)?;
    let ida = dir.join("ida.py");
    muvdump::export::write_ida_py(&ida)?;
    let ghidra = dir.join("ghidra.py");
    muvdump::export::write_ghidra_py(&ghidra)?;
    let gstruct = dir.join("ghidra_struct.py");
    muvdump::export::write_ghidra_struct_py(&gstruct)?;
    let h = dir.join("il2cpp.h");
    let hb = muvdump::export::write_il2cpp_h(meta, registry, &h)?;
    Ok((s, file_len(&ida), file_len(&ghidra), hb))
}

fn extra_exports(
    meta: &Metadata,
    registry: &TypeRegistry,
    regs: Option<&Registrations>,
    dir: &Path,
    only: &[String],
) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    muvdump::export::write_string_literals(meta, &dir.join("stringliterals.json"))?;
    let (files, bytes) = muvdump::export::write_cs_stubs(meta, registry, &dir.join("cs"))?;
    if let Some(regs) = regs {
        let entries = muvdump::export::collect_addresses(meta, registry, regs);
        muvdump::export::write_addresses_json(&entries, &dir.join("addresses.json"))?;
        muvdump::export::write_addresses_h(&entries, &dir.join("addresses.h"))?;
        re_export(meta, registry, regs, &dir.join("re"))?;
        muvdump::export::write_hooks(meta, registry, regs, only, &dir.join("hooks"))?;
    }
    let _ = (files, bytes);
    Ok(())
}

fn quick_fingerprint(paths: &locate::Paths) -> (u64, Option<SystemTime>, u64, Option<SystemTime>) {
    let meta = std::fs::metadata(&paths.meta).ok();
    let asm = std::fs::metadata(&paths.asm).ok();
    (
        meta.as_ref().map(|m| m.len()).unwrap_or(0),
        meta.and_then(|m| m.modified().ok()),
        asm.as_ref().map(|m| m.len()).unwrap_or(0),
        asm.and_then(|m| m.modified().ok()),
    )
}

fn watch_pass(paths: &locate::Paths, out: &Path, latest_only: bool) -> Result<BuildInfo, String> {
    let before = quick_fingerprint(paths);
    let meta = Metadata::load(&paths.meta)?;
    let regs = load_registrations(&paths.asm, &meta)?;
    let registry = TypeRegistry::build(&meta, Some(&regs));
    let build = buildinfo::compute(&meta, &paths.meta, &paths.asm, Some(&regs))?;
    if quick_fingerprint(paths) != before {
        return Err("game files changed while reading; waiting for a stable update".into());
    }
    let sdk_root = out.join("sdk");
    let sdk_dir = if latest_only {
        sdk_root.clone()
    } else {
        sdk_root.join(&build.build_id)
    };
    sdk::write_sdk(&meta, &registry, &sdk_dir, Some(&build))?;
    std::fs::write(
        sdk_root.join("CURRENT.txt"),
        format!(
            "{}\n{}\n{}\n",
            build.build_id,
            buildinfo::summary_line(&build),
            sdk_dir.display()
        ),
    )
    .map_err(|e| format!("write CURRENT.txt: {e}"))?;
    // append history so every build id is recorded even with --latest-only
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(sdk_root.join("history.tsv"))
        .map_err(|e| format!("open history.tsv: {e}"))?;
    writeln!(
        f,
        "{}\t{}\t{}\t{}\t{}",
        build.build_id,
        buildinfo::timestamp_utc(build.pe_timestamp),
        build.type_definitions,
        build.methods,
        sdk_dir.display()
    )
    .map_err(|e| format!("write history.tsv: {e}"))?;
    remember_paths(paths);
    Ok(build)
}

fn run_watch(opts: Opts) -> Result<(), String> {
    ui::banner("MUVDUMP  /  WATCH FOR UPDATES");
    ui::step("Locating game files...");
    let paths = resolve_paths(&opts)?;
    ui::kv("metadata", &paths.meta.display().to_string());
    ui::kv("binary", &paths.asm.display().to_string());
    ui::kv("interval", &format!("{}s", opts.interval));
    if opts.once {
        ui::kv("mode", "single pass (--once)");
    }
    if opts.latest_only {
        ui::kv("mode", "latest-only (overwrite out/sdk)");
    }

    let stop = if opts.interactive && !opts.once {
        ui::info("Press Enter to stop and return to Tools. A running export finishes first.");
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("watch-input".into())
            .spawn(move || {
                let _ = read_line();
                let _ = sender.send(());
            })
            .map_err(|e| format!("watch keyboard input: {e}"))?;
        Some(receiver)
    } else {
        if !opts.once {
            ui::info("Ctrl+C stops the watcher. Each completed update is saved below.");
        }
        None
    };

    let mut last: Option<(u64, Option<SystemTime>, u64, Option<SystemTime>)> = None;
    let mut first = true;
    loop {
        if stop.as_ref().map(|s| s.try_recv().is_ok()).unwrap_or(false) {
            break;
        }
        let fp = quick_fingerprint(&paths);
        if first || Some(fp) != last {
            let stamp = buildinfo::timestamp_utc(
                std::time::SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0),
            );
            ui::step(format!("[{stamp}] change detected, regenerating"));
            match watch_pass(&paths, &opts.out, opts.latest_only) {
                Ok(b) => {
                    ui::ok(buildinfo::summary_line(&b));
                    last = Some(fp);
                    first = false;
                    ui::kv("Saved to", opts.out.join("sdk").display().to_string());
                    ui::info("Waiting for the next file change...");
                }
                Err(e) if opts.once => return Err(e),
                Err(e) => ui::fail(format!(
                    "regenerate failed: {e}; retrying on the next check"
                )),
            }
        }
        if opts.once {
            break;
        }
        let delay = Duration::from_secs(opts.interval.max(1));
        if let Some(stop) = &stop {
            if !matches!(
                stop.recv_timeout(delay),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                break;
            }
        } else {
            std::thread::sleep(delay);
        }
    }
    Ok(())
}

fn run_diff(opts: Opts) -> Result<(), String> {
    ui::banner("MUVDUMP  /  COMPARE BUILDS");
    let old_dir = opts.old.as_deref().ok_or("diff needs --old <DIR>")?;
    let new_dir = opts.new.as_deref().ok_or("diff needs --new <DIR>")?;
    let a = locate::resolve(old_dir)
        .ok_or_else(|| format!("no game files in {}", old_dir.display()))?;
    let b = locate::resolve(new_dir)
        .ok_or_else(|| format!("no game files in {}", new_dir.display()))?;

    ui::step("loading old build");
    let meta_a = Metadata::load(&a.meta)?;
    let regs_a = load_registrations(&a.asm, &meta_a)?;
    let reg_a = TypeRegistry::build(&meta_a, Some(&regs_a));
    let build_a = buildinfo::compute(&meta_a, &a.meta, &a.asm, Some(&regs_a))?;
    ui::ok(buildinfo::summary_line(&build_a));

    ui::step("loading new build");
    let meta_b = Metadata::load(&b.meta)?;
    let regs_b = load_registrations(&b.asm, &meta_b)?;
    let reg_b = TypeRegistry::build(&meta_b, Some(&regs_b));
    let build_b = buildinfo::compute(&meta_b, &b.meta, &b.asm, Some(&regs_b))?;
    ui::ok(buildinfo::summary_line(&build_b));

    ui::step("diffing");
    let report = diff::diff(
        &meta_a,
        &reg_a,
        &build_a.build_id,
        &meta_b,
        &reg_b,
        &build_b.build_id,
        &opts.only,
    )?;
    let text = report.render(100);
    if opts.json {
        println!(
            "{{\"old\":\"{}\",\"new\":\"{}\",\"types\":{{\"old\":{},\"new\":{},\"realAdded\":{},\"realRemoved\":{},\"generatedAdded\":{},\"generatedRemoved\":{}}},\"fieldOffsetsChanged\":{},\"methodRvasChanged\":{}}}",
            build_a.build_id,
            build_b.build_id,
            report.types_old,
            report.types_new,
            report.real_added.len(),
            report.real_removed.len(),
            report.generated_added,
            report.generated_removed,
            report.field_changes.len(),
            report.method_rva_changes
        );
    } else {
        println!();
        for line in text.lines() {
            println!("{}", ui::text(line));
        }
    }

    std::fs::create_dir_all(&opts.out).map_err(|e| format!("create out dir: {e}"))?;
    let path = opts.out.join(format!(
        "diff-{}_{}.txt",
        build_a.build_id, build_b.build_id
    ));
    std::fs::write(&path, &text).map_err(|e| format!("write {}: {e}", path.display()))?;
    ui::ok(format!("report: {}", path.display()));
    Ok(())
}

fn run_verify(opts: Opts) -> Result<(), String> {
    ui::banner("MUVDUMP  /  VERIFY GAME FILES");
    ui::stage(1, 3, "Locate game files");
    let paths = resolve_paths(&opts)?;
    let before = quick_fingerprint(&paths);
    ui::kv("Game folder", paths.root.display().to_string());
    ui::stage(2, 3, "Read DLL and metadata");
    let meta = Metadata::load(&paths.meta)?;
    let pe = PeImage::load(&paths.asm)?;
    ui::stage(3, 3, "Check registration structures");
    let counts = probe_metadata_counts(&pe);
    let meta_types = meta.type_defs.len() as u64;
    let discovery = Registrations::discover(&pe, &meta);
    let dll_types = discovery
        .as_ref()
        .ok()
        .map(|r| r.field_offsets.len() as u64)
        .or_else(|| counts.map(|c| c.type_definitions));
    let modules = discovery
        .as_ref()
        .ok()
        .map(|r| r.module_method_counts.len());
    let match_ = discovery.is_ok();
    if quick_fingerprint(&paths) != before {
        return Err(
            "game files changed while reading; wait for the update to finish and retry".into(),
        );
    }
    if match_ {
        remember_paths(&paths);
    }
    let pe_ts = buildinfo::pe_timestamp(&pe.bytes);

    if opts.json {
        println!(
            "{{\"match\":{},\"verification\":\"structural\",\"exactBuildProven\":false,\"metadataVersion\":{},\"metadataTypeDefinitions\":{},\"binaryTypeDefinitions\":{},\"images\":{},\"modules\":{},\"peTimestamp\":{},\"peTimestampUtc\":\"{}\"}}",
            match_,
            meta.version,
            meta_types,
            dll_types.map(|v| v.to_string()).unwrap_or_else(|| "null".into()),
            meta.image_defs.len(),
            modules.map(|v| v.to_string()).unwrap_or_else(|| "null".into()),
            pe_ts,
            buildinfo::timestamp_utc(pe_ts)
        );
    } else {
        ui::section("COMPATIBILITY RESULT");
        ui::kv("metadata", &paths.meta.display().to_string());
        ui::kv("binary", &paths.asm.display().to_string());
        show_identity(&paths);
        ui::kv("build time", buildinfo::timestamp_utc(pe_ts));
        ui::kv(
            "type defs (dll/meta)",
            &format!(
                "{} / {}",
                dll_types
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into()),
                meta_types
            ),
        );
        ui::kv(
            "modules / images",
            &format!(
                "{} / {}",
                modules.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                meta.image_defs.len()
            ),
        );
        if match_ {
            ui::ok("COMPATIBLE - registration structures match this metadata");
            ui::info("This checks structure, not exact provenance. Use files from the same installation/update.");
        } else {
            ui::fail("INCOMPATIBLE or unsupported registration layout - use a matching DLL + metadata pair");
        }
    }
    if match_ {
        Ok(())
    } else {
        Err(format!(
            "pair verification failed: {}",
            discovery.err().unwrap_or_default()
        ))
    }
}

fn run_schema_diff(opts: Opts) -> Result<(), String> {
    let old = opts
        .query
        .first()
        .ok_or("schema-diff needs <old.json> <new.json>")?;
    let new = opts
        .query
        .get(1)
        .ok_or("schema-diff needs <old.json> <new.json>")?;
    let old_json = std::fs::read_to_string(old).map_err(|e| format!("read {old}: {e}"))?;
    let new_json = std::fs::read_to_string(new).map_err(|e| format!("read {new}: {e}"))?;
    let oj = muvdump::json::parse(&old_json)?;
    let nj = muvdump::json::parse(&new_json)?;
    let text = diff::schema_diff(&oj, &nj, &opts.only)?;
    for line in text.lines() {
        println!("{}", ui::text(line));
    }
    Ok(())
}

fn run_locate(opts: Opts) -> Result<(), String> {
    ui::banner("MUVDUMP  /  CHOOSE GAME FOLDER");
    ui::step("scanning for game installs");
    let paths = if opts.game.is_some() || opts.meta.is_some() || opts.asm.is_some() {
        Some(resolve_paths(&opts)?)
    } else if opts.interactive || std::io::stdin().is_terminal() {
        pick_paths(&locate::candidates())?
    } else {
        for paths in locate::candidates() {
            println!("{}\n  {}", paths.root.display(), paths.meta.display());
        }
        return Ok(());
    };
    if let Some(paths) = paths {
        let meta = Metadata::load(&paths.meta)?;
        load_registrations(&paths.asm, &meta)?;
        show_identity(&paths);
        remember_paths(&paths);
        ui::ok(format!("selected game folder: {}", paths.root.display()));
    }
    Ok(())
}

fn compile_dummydll(dir: &Path) -> Result<(), String> {
    use std::process::Command;
    let mut hosts = vec![PathBuf::from("dotnet")];
    #[cfg(windows)]
    for key in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(base) = std::env::var_os(key) {
            hosts.push(PathBuf::from(base).join("dotnet/dotnet.exe"));
        }
    }
    // PATH may contain a runtime-only x86 host while the SDK is installed in x64.
    let dotnet = hosts
        .into_iter()
        .find(|host| {
            Command::new(host)
                .arg("--list-sdks")
                .output()
                .map(|o| {
                    o.status.success()
                        && String::from_utf8_lossy(&o.stdout).lines().any(|line| {
                            line.split('.')
                                .next()
                                .and_then(|v| v.parse::<u32>().ok())
                                .map(|v| v >= 8)
                                .unwrap_or(false)
                        })
                })
                .unwrap_or(false)
        })
        .ok_or(
            "DummyDll compilation requires .NET SDK 8 or newer; the core dumper does not need .NET",
        )?;
    let build = dir.join("build");
    let output = Command::new(&dotnet)
        .arg("run")
        .arg("--project")
        .arg(&build)
        .args(["-c", "Release", "--"])
        .arg(
            dir.canonicalize()
                .map_err(|e| format!("resolve DummyDll directory: {e}"))?,
        )
        .output();
    match output {
        Ok(o) => {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            if o.status.success() {
                let dlls = std::fs::read_dir(dir.join("DummyDll"))
                    .map(|it| {
                        it.flatten()
                            .filter(|e| e.path().extension().map(|x| x == "dll").unwrap_or(false))
                            .count()
                    })
                    .unwrap_or(0);
                ui::ok(format!(
                    "{dlls} assemblies -> {}",
                    dir.join("DummyDll").display()
                ));
                for line in combined
                    .lines()
                    .filter(|l| l.starts_with("muvdump:"))
                    .take(1)
                {
                    println!("    {line}");
                }
                if dlls == 0 {
                    return Err("DummyDll builder returned success but wrote no assemblies".into());
                }
                Ok(())
            } else {
                Err(format!(
                    "DummyDll build failed; install the .NET SDK and check NuGet access.\n{}",
                    combined
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .rev()
                        .take(6)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect::<Vec<_>>()
                        .join("\n")
                ))
            }
        }
        Err(e) => Err(format!(
            "could not run dotnet: {e}; install the .NET SDK to use --compile"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_commands_before_scanning() {
        assert!(parse(&["typo".into()]).is_err());
        assert!(parse(&["auto".into(), "--json".into()]).is_err());
        assert!(parse(&["watch".into(), "--interval".into(), "0".into()]).is_err());
        assert!(parse(&["info".into(), "--json".into()]).unwrap().json);
    }

    #[test]
    fn accepts_a_dragged_game_folder() {
        let folder = std::env::temp_dir();
        let opts = parse(&[folder.display().to_string()]).unwrap();
        assert_eq!(opts.cmd, "auto");
        assert_eq!(opts.game, Some(folder));
    }

    #[test]
    fn parses_decimal_and_hex_addresses() {
        assert_eq!(parse_addr("12345"), Some(12345));
        assert_eq!(parse_addr("0x12345"), Some(0x12345));
        assert_eq!(parse_addr("8608D0"), Some(0x8608d0));
        assert_eq!(parse_addr("garbage"), None);
    }
}
