# muvdump

<p align="center">
  <img src="assets/logo.svg" width="128" height="128" alt="muvdump logo">
</p>

<p align="center">
  <a href="https://github.com/ahbabahsb01-bot/muvdump/releases/latest"><img alt="release" src="https://img.shields.io/github/v/release/ahbabahsb01-bot/muvdump"></a>
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/github/license/ahbabahsb01-bot/muvdump"></a>
  <a href="https://github.com/ahbabahsb01-bot/muvdump/actions/workflows/ci.yml"><img alt="ci" src="https://github.com/ahbabahsb01-bot/muvdump/actions/workflows/ci.yml/badge.svg"></a>
</p>

IL2CPP auto-dumper and SDK generator. Pure Rust, no external crates, no .NET
runtime. Works with a `global-metadata.dat` (v27-31) + `GameAssembly.dll`
(PE32+ / x64) pair.

## Target game

This tool is built for one specific title: **Muv Luv Girls Garden X**, the
`muv_luv_girlsgardenx_cl` Unity client (Unity 6000.0.59f2 / IL2CPP,
`global-metadata.dat` version 31, x64). `auto`/`watch` find that install (standard
`muv_luv_girlsgardenx_cl_Data\il2cpp_data\Metadata\global-metadata.dat` plus
`GameAssembly.dll`), verify the two files are from the same build, and dump.

The engine is generic IL2CPP, so the same pipeline works for any metadata
v27-31 + PE32+ (x64) game, but it is only validated end-to-end against this one
(installed build 2026-11-26 and the newer 2026-12-02 build).

> Independent interoperability / reverse-engineering tool. Not affiliated with or
> endorsed by the game's developer or publisher. It ships no game assets - only
> the dumper and the generated SDK metadata for the machine it is run on.

## Quick start

```powershell
.\.muvdump\build.ps1        # build once
.\.muvdump\run.ps1          # = auto: locate, verify pair, write SDK
```

`auto` with no arguments finds the game (standard `<name>_Data\il2cpp_data\...`
layout or loose `GameAssembly.dll` + `global-metadata.dat`), checks the two files
are from the same build, then writes the SDK to `out\sdk\`. The last used game
folder is remembered in `%APPDATA%\muvdump\config.json`.

## Commands

| Command | What it does |
|---|---|
| `auto` | locate, verify the DLL+metadata pair, write the SDK |
| `sdk` | write the SDK (`--full` also writes strings, addresses, C# stubs, RE export) |
| `dump` | only `dump.cs` |
| `search <query>` | find a type / field / method with offset or RVA |
| `info` | metadata summary |
| `locate` | scan for game installs (incl. Steam libraries) and pick one (saved) |
| `strings` | write `stringliterals.json` |
| `addresses` | write `addresses.json` + `addresses.h` (`Type::Method -> RVA/VA`) |
| `cs` | write C# stub SDK (`out/cs/<Image>.cs`) |
| `re` | write RE export (`script.json`, `ida.py`, `ghidra.py`, `ghidra_struct.py`, `il2cpp.h`) |
| `dummydll [--compile]` | real .NET DummyDll: one loadable assembly per image (built with Mono.Cecil) |
| `find <addr>` | reverse-lookup a method by RVA/VA |
| `verify` | check the DLL+metadata pair; exit 0/1, `--json` |
| `hooks [--only A,B]` | Harmony-ready method RVA list (`hooks.cs`/`hooks.h`/`hooks.json`) |
| `schema-diff <old> <new>` | offline diff of two `schema.json` (no binaries) |
| `watch` | poll the game files; regenerate the SDK automatically when the game updates |
| `diff --old <DIR> --new <DIR>` | compare two game builds |
| `--version` | print the tool version |

Options: `--game`, `--meta`, `--asm`, `--out`, `--full`, `--only <A,B>`,
`--json`, `--old`, `--new`, `--interval <sec>` (watch), `--once` (watch single
pass), `--latest-only` (watch overwrite), `--compile` (dummydll), `--pause`,
`--no-reg`, `--no-color`.

## Easy launch

Double-click `muvdump.exe` (or run it with no arguments) and it opens an
interactive menu instead of closing instantly:

```
  menu
   1) Dump + build SDK (auto)
   2) Watch for game updates
   3) Search a type / field / method
   4) Find a method by address
   5) Locate / set game folder
   6) Info (metadata summary)
   0) Exit
```

Game folders are found automatically: current/driver folders, remembered path
(`%APPDATA%\muvdump\config.json`), and **Steam libraries** (registry +
`libraryfolders.vdf`). If several are found, `locate` lists them and lets you
pick one. The exe carries an icon and Windows version info.

## Auto-update / watch

```powershell
.\.muvdump\run.ps1 watch                       # watch the remembered/auto-detected game
.\.muvdump\run.ps1 watch --game D:\muv-luv --interval 10
.\.muvdump\run.ps1 watch --once                # single check, good for scripts/CI
```

Each detected build is dumped to `out\sdk\<buildId>\` (offsets.cs, offsets.hpp,
schema.json, dump.cs, build.json) and `out\sdk\CURRENT.txt` names the latest one.
A `buildId` is `<metadataSha8>-<peTimestamp>`, so you always know which SDK
belongs to which game build.

Add `--latest-only` to overwrite `out\sdk\` in place instead of one folder per
build (keeps disk flat); every build id is still recorded in `out\sdk\history.tsv`.

## Diff between builds

```powershell
.\.muvdump\run.ps1 diff --old D:\muv-luv --new D:\MuvLuvDamagePlugin
```

Reports added/removed types, changed field offsets and shifted method RVAs, and
writes a `diff-<old>_<new>.txt` report. Compiler-generated names (`<>c`, `d__`,
`DisplayClass`) are split out so the real signal stands out, and field changes
are also printed as suggested constant updates. Example (11-26 vs 12-02 build):

```
types: 36553 -> 36560   real +4 / -0   (generated +307 / -302)
field offsets changed: 167   fields +41 / -35
method RVAs changed: 182221   methods +70 / -72

[+] real types added (4):
    + Assets.Api.Client.CircleBattleRewardStatus
    + Assets.Api.Client.CircleBattleRewardStatusResult
    ...
```

## Verify, watchlist, hooks

```powershell
.\.muvdump\run.ps1 verify --game D:\muv-luv        # exit 0 if the pair matches, 1 if not
.\.muvdump\run.ps1 verify --json                   # machine-readable, for CI

# diff/watch restricted to the types you care about
.\.muvdump\run.ps1 diff --old D:\muv-luv --new D:\MuvLuvDamagePlugin --only StatusView,PawnView
.\.muvdump\run.ps1 hooks --only StatusView,PawnView   # or just `hooks` for the built-in watchlist
```

`hooks` writes `hooks/hooks.cs`, `hooks/hooks.h` and `hooks/hooks.json` with
`Type::Method -> RVA` for Harmony/Detours. Overloaded methods are named with
their parameter count (`_ctor_0`, `_ctor_1`, ...). `--only` matches a type's full
name, short name or `.Suffix`, case-insensitively. `schema-diff <old> <new>`
compares two saved `schema.json` files with no binaries present; types are
matched by `fullName` and repeated names are paired in file order.

## Extra exports

| Command | Output |
|---|---|
| `strings` | `stringliterals.json` (every string literal). |
| `addresses` | `addresses.json` + `addresses.h` (`Type::Method -> RVA/VA`, for hooking). |
| `cs` | `cs/<Image>.cs` C# reference stubs (namespaces, classes, fields, properties, methods). |
| `re` | `re/script.json` (method VA -> name + field offsets), `re/ida.py`, `re/ghidra.py`, `re/ghidra_struct.py`, `re/il2cpp.h` (struct layouts). |
| `find <addr>` | lists the method(s) at an RVA/VA. |

`muvdump sdk --full` writes all of the above next to the standard SDK files.
The `ida.py` / `ghidra.py` scripts read `script.json` and rename functions in
IDA/Ghidra. The C# stubs are reference output (namespaces + nested types are
preserved and identifiers sanitized, but they are not guaranteed to compile
as-is).

## SDK output (`out\sdk\`)

| File | Contents |
|---|---|
| `build.json` | build fingerprint: buildId, PE timestamp, metadata/binary SHA-256, images/types/methods, registration addresses. |
| `offsets.cs` | C# `namespace MuvSdk.Offsets` with `public const int Type_Field = 0xNN`. |
| `offsets.hpp` | C++ `namespace muvsdk::offsets` with `constexpr std::ptrdiff_t`. |
| `schema.json` | Machine-readable: every class with `name`/`fullName`/image/kind/parent, fields (name/type/offset/static/const) and methods (name/return/params/rva/slot). |
| `dump.cs` | IL2CppDumper-style listing (RVA/offset/VA per method, offsets, enum values). |

Offsets are for the **backing fields** IL2CPP stores (`<CurrentHp>k__BackingField`
= `0x10`); the property name is `CurrentHp`. Type identifiers are disambiguated
by namespace + declaring chain, so the offsets files always compile.

## DummyDll

`dummydll` writes a real .NET reference assembly set (one DLL per game image)
that dnSpy / ILSpy / `Assembly.LoadFrom` can open, with types, fields, methods
and properties. It works by generating a small C# project that drives
Mono.Cecil from `schema.json` - no C# source compilation of the dumped types.

```powershell
.\.muvdump\run.ps1 dummydll                 # writes out\dummydll\ (schema.json + build\)
.\.muvdump\run.ps1 dummydll --compile       # also builds out\dummydll\DummyDll\*.dll
```

`--compile` needs a .NET SDK and NuGet access (restores Mono.Cecil on first run).
BCL images (`mscorlib`, `System.*`, `Mono.*`) are skipped; the real ones already
exist. Every written assembly is read back to verify it is valid.

## CI / release

`.github/workflows/ci.yml` builds and tests on every push/PR.
`.github/workflows/release.yml` builds the exe and attaches it to the GitHub
Release on every `v*` tag push.

## How it works

| Stage | Implementation |
|---|---|
| Locate | `src/locate.rs` (standard + loose layouts, common-root scan) + `src/config.rs` (remembered path). |
| Metadata | `src/metadata.rs` parses the v27-31 header and every section. |
| Pair check | `src/registrations.rs` reads `typeDefinitionsSizesCount`/`typesCount` from the DLL and compares with the metadata. |
| Binary | `src/pe.rs` maps the PE32+ image. |
| Discovery | `src/registrations.rs` finds `Il2CppCodeRegistration` and `Il2CppMetadataRegistration` by structural signatures, then decodes methods, types, field offsets, type sizes, generic instances. |
| Types | `src/types.rs` decodes `Il2CppType`, renders C# names incl. generics, resolves offsets and default values. |
| SDK / build info | `src/sdk.rs`, `src/buildinfo.rs`. |
| Extra exports | `src/export.rs` (strings, addresses, C# stubs, RE export, find). |
| Diff | `src/diff.rs` compares two registries. |
| Hashing | `src/hash.rs` (SHA-256, pure std). |

## Validated

- Installed build (`D:\muv-luv`, 2026-11-26): 36,553 types, 242,947 methods, pair verified.
- Newer build (2026-12-02): 36,560 types, 242,977 methods, pair verified.
- `StatusView` offsets `0x10`..`0x5C`, `PawnView` `0x10`..`0x34`,
  `PawnReceivedDamageEvent` `Pawn 0x18 / HpDamageAmount 0x20 / Flags 0x28 / SourcePawn 0x38`.
- `schema.json` parses; offsets files have no duplicate type names.
- Diff detects shifted method RVAs (e.g. `get_CurrentHp 0x85F8D0 -> 0x8608D0`).
- `dummydll --compile` emits 137 loadable assemblies (Cecil write-back verified);
  the CLR loads them (`Api.dll`: 2637 types; `StatusView` : `Object`, 15 fields).

## Limits

- Metadata v27-31, PE32+ (x64) only.
- Offset diff counts compiler-generated names as added/removed when their
  indices shift between builds; use the net counts and the field/RVA sections.
- No DummyDll export and no custom-attribute decoding.
