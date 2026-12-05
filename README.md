# muvdump

<p align="center">
  <img src="assets/logo.svg" width="128" height="128" alt="muvdump logo">
</p>

<p align="center">
  <a href="https://github.com/ahbabahsb01/muvdump/releases/latest"><img alt="release" src="https://img.shields.io/github/v/release/ahbabahsb01/muvdump"></a>
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/github/license/ahbabahsb01/muvdump"></a>
  <a href="https://github.com/ahbabahsb01/muvdump/actions/workflows/ci.yml"><img alt="ci" src="https://github.com/ahbabahsb01/muvdump/actions/workflows/ci.yml/badge.svg"></a>
</p>

**Find the game files. Check compatibility. Generate an SDK. No game-version selection.**

An offline IL2CPP auto-dumper, built around **Muv Luv Girls Garden X** and its
`muv_luv_girlsgardenx_cl` client. Install paths, executable names and patch dates
are not hardcoded. Detection uses the files on your machine, not a list of game
releases. The core executable is pure Rust with no external crates or .NET runtime.

## Download And Run

1. Download **[muvdump.exe](https://github.com/ahbabahsb01/muvdump/releases/latest/download/muvdump.exe)** from the [latest release](https://github.com/ahbabahsb01/muvdump/releases/latest). Rust is not needed.
2. Double-click it and press **Enter** or choose **1: Build SDK**. The workspace shows your selected game and output location, and stays open after success or failure.
3. If several file pairs are found, choose one. If nothing is found, paste the game folder, not the launcher folder.

You can also **drag the game folder onto the exe**, or run:

```powershell
.\muvdump.exe auto
.\muvdump.exe auto --game "E:\Games\YourGame"
```

A dragged-folder launch writes next to the executable and waits for Enter before
closing when attached to a terminal, so its result stays readable.

Menu output goes to `out\` next to the executable. CLI output goes to `out\`
in the current working directory; change it with `--out`. Choose **4: Open results**
to open the output folder. **3: Tools & full export** contains verification, full
export, search, address lookup, game details, watch mode and an output-folder setting.
Empty search/address prompts cancel, and invalid folder choices can be corrected
without restarting. The selected file pair stays selected throughout the session.

The release includes `SHA256SUMS.txt` for checking the download. No game binaries,
assets or generated game SDKs are bundled with the executable.

## Automatic Detection

- Finds `GameAssembly.dll` and either a loose `global-metadata.dat` or the standard Unity `<client>_Data\il2cpp_data\Metadata\global-metadata.dat` layout.
- Scans the current/executable directories and their parents, common drive locations, and Steam libraries. This is a bounded scan, not a recursive crawl of every disk.
- Remembers a structurally compatible file pair in `%APPDATA%\muvdump\config.json`, including the selected metadata when a folder contains multiple candidates. Older folder-only settings still work. Missing files trigger a fresh scan.
- Lists multiple candidates instead of silently dumping a different game. Noninteractive commands return an actionable error if the choice is ambiguous.
- Reads the product/developer from Unity's `app.info` and the Unity version from `globalgamemanagers`, when those files are available. Missing identity is shown as unavailable, not guessed.
- Reads the metadata format from its header and fingerprints the actual parsed bytes. No patch number or metadata version needs to be entered.

Explicit options are authoritative: a bad `--game`, `--meta` or `--asm` fails,
rather than falling back to another installation. For files in different folders:

```powershell
.\muvdump.exe auto --meta "E:\Extracted\global-metadata.dat" --asm "E:\Extracted\GameAssembly.dll"
```

**Detection is not universal format support.** The current parser accepts the
validated **metadata v31 + Windows PE32+ AMD64** format. Other versions, encrypted
metadata and unsupported native layouts produce errors instead of a guessed SDK.
The original target game is the tested reference, not a hardcoded version gate.

## File Compatibility

`verify` checks registration structures, module names and metadata relationships.
A successful check means **structurally compatible**, not cryptographic proof that
two files came from the same update. Counts alone cannot prove that. Always use
the DLL and metadata shipped together by the same installation/update.

```powershell
.\muvdump.exe verify --game "E:\Games\YourGame"
.\muvdump.exe verify --json
.\muvdump.exe info --json
```

JSON modes write only JSON to stdout on success; diagnostics go to stderr.
Verification failure returns a nonzero exit code. The JSON result labels this
check as `structural` and includes `exactBuildProven: false`.

## Commands

| Command | Result |
|---|---|
| No arguments | SDK workspace with game/output context, build progress, recovery hints and Tools. |
| `auto` / `sdk` | Locate, check compatibility and write the core SDK. |
| `sdk --full` | Also export strings, addresses, C# source stubs, hooks and RE helpers. |
| `locate` | List/select an installation; `locate --game <folder>` validates and remembers it. |
| `info` | Detected identity and metadata counts; supports `--json`. |
| `verify` | Structural pair check; exit 0/1, optional `--json`. |
| `watch` | Regenerate when the selected game files change. |
| `diff --old <folder> --new <folder>` | Compare two DLL/metadata pairs; supports `--json`. |
| `schema-diff <old.json> <new.json>` | Compare saved schemas without game binaries. |
| `search <query>` | Find types, fields and method signatures; show RVA/VA when available. |
| `find <address>` | Reverse-lookup a method address. Use `0x` for hex, digits alone for decimal. |
| `dump` | Write the `dump.cs` listing only. |
| `strings` | Write `stringliterals.json`. |
| `addresses` | Write `addresses.json` and `addresses.h`. |
| `cs` | Write browsing-oriented C# source stubs in `cs/`. |
| `re` | Write IDA/Ghidra helpers and reference declarations in `re/`. |
| `hooks [--only <A,B>]` | Write method RVAs for all types, or filter explicitly. |
| `dummydll [--compile]` | Generate/build browsing-only .NET skeletons; see limitations below. |
| `--help` / `--version` | All options / application version. |

Common options: `--game`, `--meta`, `--asm`, `--out`, `--full`, `--only A,B`,
`--no-reg`, `--no-color`, `--pause`. Use `--no-reg` for metadata-only output
without field offsets or method RVAs. JSON is available for `verify`, `info`
and `diff`; it never opens a selection prompt or pauses for Enter.
For an extracted metadata file without `GameAssembly.dll`, use
`info --no-reg --meta <file>` (add `--json` for automation), or `sdk --no-reg --meta <file>`.
Missing option values, incompatible flags and missing command arguments fail before scanning.
Hook exports use discovered types by default, without a game-specific watchlist.
Use `--only A,B` to narrow `hooks` or the hooks included by `sdk --full`.

## Watch And Compare

```powershell
.\muvdump.exe watch --interval 10
.\muvdump.exe watch --once
.\muvdump.exe watch --latest-only
.\muvdump.exe diff --old "E:\Builds\Before" --new "E:\Builds\After" --only StatusView,PawnView
.\muvdump.exe schema-diff "E:\SDKs\Before\schema.json" "E:\SDKs\After\schema.json"
```

`watch` follows the selected pair of files; it does not download game patches or
update muvdump itself. In the workspace, press **Enter** to return to Tools after
the current export finishes. Stop a CLI watcher with **Ctrl+C**. Failed passes are retried; with
`--once`, failure returns a nonzero exit code instead of reporting success.

By default, builds are stored in `out\sdk\<buildId>\`; `CURRENT.txt` points to
the last completed core SDK, and `history.tsv` records completed passes.
`--latest-only` overwrites `out\sdk\` instead of keeping snapshots.

A build ID is `<metadataSha16>-<binarySha16>`, derived from both parsed file
contents. Full SHA-256 values are in `build.json`. The PE timestamp is displayed
for context, not treated as a reliable patch version or unique build identity.
Older snapshot IDs remain readable folders but are not reused as new IDs.

Diffs identify types by image plus qualified name, and methods by parameter/return
types, by-reference flags and generic arity. Ambiguous or malformed schemas fail clearly;
regenerate old schemas if they lack enough information to distinguish definitions.
Compiler-generated names may still churn between builds.

## SDK Output

| File | Contents |
|---|---|
| `build.json` | Both content hashes, build ID, detected metadata version, counts and registration addresses. |
| `offsets.cs` | C# constants in `MuvSdk.Offsets`. |
| `offsets.hpp` | C++ offset constants in `muvsdk::offsets`. |
| `schema.json` | Images, qualified type names, fields, method signatures and addresses. |
| `dump.cs` | Readable IL2CPP type/method/field listing. |

Identifiers in the offsets files escape language keywords and resolve collisions.
Offsets refer to stored fields, including compiler backing fields such as
`<CurrentHp>k__BackingField`, not the property accessor itself.

New exports track generated files with small ownership manifests. Rerunning a
different export mode removes unchanged, tracked extras from the previous run;
modified tracked files cause an error so you can preserve them or choose a fresh
output folder. Untracked files are retained. Output generated by older versions
without a manifest cannot be pruned safely; use a fresh `--out` folder when
switching modes in an old output directory.

**Extra outputs are not interchangeable with native layouts or interop assemblies:**

- `cs/` contains reference listings, not guaranteed compilable application source.
- `re/ida.py` and `re/ghidra.py` use `script.json` for naming. `ghidra_struct.py` uses opaque, offset-preserving byte regions where field sizes are unknown; it is not a complete native type reconstruction.
- `re/il2cpp.h` has illustrative declarations, not ABI-correct layouts. Do not cast game memory to these structures; use `offsets.hpp`/`schema.json` for actual offsets.
- `dummydll` currently emits **lossy, name-oriented browsing skeletons**. Field types, method signatures, constructors, properties, enum values, inheritance and nesting are not faithfully reconstructed. These DLLs are not suitable as plugin references or Il2CppInterop input.

```powershell
.\muvdump.exe dummydll             # write schema + Mono.Cecil builder
.\muvdump.exe dummydll --compile   # build browsing DLLs; needs .NET SDK 8+ + NuGet
```

The .NET SDK requirement applies only to `dummydll --compile`. Installed Windows
SDK locations are checked if PATH points to a runtime-only host. Builder/write/read-back
failures now propagate as failures; a loadable DLL alone does not prove semantic accuracy.

## Build From Source

```powershell
.\build.ps1
.\run.ps1 auto
.\run.ps1 verify --json
```

The launcher performs an incremental build every time, so updating the source
cannot silently launch an old exe. Both scripts keep artifacts in this project's
`target/` regardless of global Cargo settings.

```powershell
cargo test --locked --target-dir target
cargo build --release --locked --target-dir target
```

To also compile and run the generated DummyDll builder tests, set
`MUVDUMP_TEST_DOTNET` to a .NET SDK host (for example, `dotnet` or its full path)
before running `cargo test`. CI and release builds enable this check with .NET 8.

Windows resources are embedded by `build.rs`; building the icon requires `windres`
(MinGW). CI builds and tests main/PR changes. Release tags additionally run tests,
check that the tag matches `--version`, and publish the exe plus its SHA-256 checksum.

## Limits And Safety

- Offline Windows x64 IL2CPP files only, currently validated for metadata v31. Automatic detection does not bypass unsupported or protected formats.
- Structural pair verification cannot establish exact same-build provenance without a trusted manifest.
- SDK files are written individually, not as one atomic transaction. The completion marker `build.json` is published only after the requested SDK/full export finishes. Keep a previous snapshot or use a fresh `--out` directory for important comparisons; rerun after an interrupted export.
- No live process dumping, game auto-patching or custom-attribute reconstruction. The tool reads game files and writes only its own output/configuration.
- Automated fixtures cover detection, malformed inputs and output regressions. Real-game coverage remains narrower than all possible Unity/native layouts.

Independent interoperability/reverse-engineering tool, not affiliated with or
endorsed by the game's developer or publisher. Use only files you are authorized
to inspect and comply with the applicable license and law.
