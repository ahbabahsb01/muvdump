use std::path::{Path, PathBuf};
use std::process::ExitCode;

use muvdump::locate;
use muvdump::metadata::Metadata;
use muvdump::output::{dump_cs, search, summary};
use muvdump::pe::PeImage;
use muvdump::registrations::{probe_code_registration, probe_metadata_counts, Registrations};
use muvdump::sdk;
use muvdump::types::TypeRegistry;
use muvdump::ui;

const USAGE: &str = r#"muvdump - IL2CPP auto-dumper and SDK generator (Muv Luv Girls Garden X)

USAGE:
  muvdump auto    [options]            locate files, verify DLL+metadata pair, dump + SDK
  muvdump sdk     [options]            write SDK (offsets.cs, offsets.hpp, schema.json, dump.cs)
  muvdump dump    [options]            write only the dump.cs listing
  muvdump search  <query> [options]    find a type/field/method with its offset
  muvdump info    [options]            metadata summary

OPTIONS:
  --game <DIR>     game folder (with <name>_Data\il2cpp_data\... or loose files)
  --meta <FILE>    explicit global-metadata.dat
  --asm  <FILE>    explicit GameAssembly.dll
  --out  <DIR>     output folder (default: out)
  --no-reg         metadata only (skip binary, no offsets/RVAs)
  --no-color       disable colored output

With no arguments, 'auto' runs against the current folder.
"#;

#[derive(Default)]
struct Opts {
    cmd: String,
    game: Option<PathBuf>,
    meta: Option<PathBuf>,
    asm: Option<PathBuf>,
    out: PathBuf,
    no_reg: bool,
    query: Vec<String>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        out: PathBuf::from("out"),
        ..Default::default()
    };
    let mut i = 0;
    if let Some(first) = args.first() {
        if !first.starts_with('-') {
            o.cmd = first.clone();
            i = 1;
        }
    }
    if o.cmd.is_empty() {
        o.cmd = "auto".into();
    }
    while i < args.len() {
        match args[i].as_str() {
            "--game" => {
                i += 1;
                o.game = Some(PathBuf::from(args.get(i).ok_or("--game needs a value")?));
            }
            "--meta" => {
                i += 1;
                o.meta = Some(PathBuf::from(args.get(i).ok_or("--meta needs a value")?));
            }
            "--asm" => {
                i += 1;
                o.asm = Some(PathBuf::from(args.get(i).ok_or("--asm needs a value")?));
            }
            "--out" => {
                i += 1;
                o.out = PathBuf::from(args.get(i).ok_or("--out needs a value")?);
            }
            "--no-reg" => o.no_reg = true,
            "--no-color" => {}
            "-h" | "--help" => return Err(String::new()),
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => o.query.push(other.to_string()),
        }
        i += 1;
    }
    Ok(o)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ui::init_color(args.iter().any(|a| a == "--no-color"));
    let opts = match parse(&args) {
        Ok(o) => o,
        Err(e) => {
            if e.is_empty() {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            eprintln!("{} {}", ui::red("error:"), e);
            print!("\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };

    match run(opts) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("\n{} {}", ui::red("error:"), e);
            ExitCode::FAILURE
        }
    }
}

fn run(opts: Opts) -> Result<(), String> {
    let timer = ui::Timer::start();
    ui::banner("muvdump - IL2CPP auto-dumper / SDK generator");
    ui::flush();

    // ---- locate ----
    ui::step("locating game files");
    let paths = locate::resolve_explicit(
        opts.game.as_deref(),
        opts.meta.as_deref(),
        opts.asm.as_deref(),
    )
    .ok_or("could not find global-metadata.dat + GameAssembly.dll; pass --game/--meta/--asm")?;
    ui::kv("metadata", &paths.meta.display().to_string());
    ui::kv("binary", &paths.asm.display().to_string());

    // ---- metadata ----
    ui::step("parsing metadata");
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
            let regs = if opts.no_reg {
                None
            } else {
                Some(load_registrations(&paths.asm, Some(&meta))?)
            };
            let registry = TypeRegistry::build(&meta, regs.as_ref());
            return search(&meta, &registry, &opts.query.join(" "));
        }
        "dump" | "sdk" | "auto" => {}
        other => return Err(format!("unknown command '{other}'")),
    }

    // ---- binary + verification ----
    let mut registry_holder: Option<Registrations> = None;
    if !opts.no_reg {
        ui::step("verifying DLL + metadata pair");
        let pe = PeImage::load(&paths.asm)?;
        ui::kv("image base", &format!("{:#x}", pe.image_base));
        if let Some(cr) = probe_code_registration(&pe) {
            ui::kv("code registration", &format!("{:#x}", cr.0));
            ui::kv("modules", &cr.1.to_string());
            if cr.1 != meta.image_defs.len() {
                ui::warn(format!(
                    "module count {} != metadata images {}",
                    cr.1,
                    meta.image_defs.len()
                ));
            }
        }
        if let Some(mc) = probe_metadata_counts(&pe) {
            ui::kv("metadata registration", &format!("{:#x}", mc.metadata_registration_va));
            let same = mc.type_definitions == meta.type_defs.len() as u64;
            ui::kv(
                "type defs (dll/meta)",
                &format!("{} / {}", mc.type_definitions, meta.type_defs.len()),
            );
            if same {
                ui::ok("DLL and metadata come from the same build");
            } else {
                ui::warn(
                    "DLL and metadata do NOT match - wrong GameAssembly.dll for this global-metadata.dat",
                );
            }
        }

        ui::step("discovering registrations");
        let regs = Registrations::discover(&pe, &meta)
            .map_err(|e| format!("registration discovery failed: {e}"))?;
        ui::kv("code registration", &format!("{:#x}", regs.code_registration_va));
        ui::kv("metadata registration", &format!("{:#x}", regs.metadata_registration_va));
        ui::kv("method pointers", &regs.method_pointers.len().to_string());
        registry_holder = Some(regs);
    } else {
        ui::warn("running without binary (--no-reg): no offsets or RVAs");
    }

    let registry = TypeRegistry::build(&meta, registry_holder.as_ref());

    // ---- output ----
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
            ui::step("writing SDK");
            let stats = sdk::write_sdk(&meta, &registry, &sdk_dir)?;
            ui::ok(format!(
                "{} field offsets across {} types, {} methods",
                stats.field_offsets, stats.con_types, stats.methods
            ));
            println!();
            println!("  {}", ui::bold(&format!("output: {}", sdk_dir.display())));
            for (name, bytes) in &stats.files {
                ui::kv(name, &format!("{} bytes", bytes));
            }
        }
        _ => unreachable!(),
    }

    println!();
    ui::kv("done in", &timer.elapsed());
    Ok(())
}

fn file_len(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

fn load_registrations(asm: &Path, meta: Option<&Metadata>) -> Result<Registrations, String> {
    let pe = PeImage::load(asm)?;
    match meta {
        Some(m) => Registrations::discover(&pe, m)
            .map_err(|e| format!("registration discovery failed: {e}")),
        None => Err("metadata required for registration discovery".into()),
    }
}
