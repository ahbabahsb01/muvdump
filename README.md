# muvdump

IL2CPP auto-dumper and SDK generator for the Muv Luv Girls Garden X build
(`global-metadata.dat` v27-31 + `GameAssembly.dll`, Unity 6000, x64).
Pure Rust, no external crates, no .NET runtime, no Il2CppDumper.

## Quick start

```powershell
# build once
.\.muvdump\build.ps1

# locate the game, verify the DLL+metadata pair, write the SDK
.\.muvdump\run.ps1                 # = muvdump auto
```

`run.ps1` with no arguments runs `auto`: it finds the files, checks that the
`GameAssembly.dll` and `global-metadata.dat` are from the same build, then
writes the SDK to `out\sdk\`.

## Commands

| Command | What it does |
|---|---|
| `auto` | locate (or use `--game/--meta/--asm`), verify the pair, write the SDK |
| `sdk` | same SDK output, no auto-locate chatter |
| `dump` | only the `dump.cs` listing |
| `search <query>` | find a type / field / method with offset or RVA |
| `info` | metadata summary |

Options: `--game <DIR>`, `--meta <FILE>`, `--asm <FILE>`, `--out <DIR>`,
`--no-reg` (metadata only), `--no-color`.

Examples:

```powershell
.\.muvdump\run.ps1 search StatusView                 # offsets + method RVAs
.\.muvdump\run.ps1 search PawnReceivedDamageEvent
.\.muvdump\run.ps1 auto --game D:\muv-luv            # dump the installed build
.\.muvdump\run.ps1 auto --out D:\somewhere\out
```

## SDK output (`out\sdk\`)

| File | Contents |
|---|---|
| `offsets.cs` | C# `namespace MuvSdk.Offsets` with `public const int Type_Field = 0xNN` per instance field. |
| `offsets.hpp` | C++ `namespace muvsdk::offsets` with `constexpr std::ptrdiff_t`. |
| `schema.json` | Machine-readable: every class with image, kind, parent, fields (name/type/offset/static/const) and methods (name/return/params/rva/slot). |
| `dump.cs` | IL2CppDumper-style listing (RVA/offset/VA per method, field offsets, enum values). |

Note: offsets are for the **backing fields** IL2CPP actually stores
(`<CurrentHp>k__BackingField` = `0x10`); the property name is `CurrentHp`.

## How it works

| Stage | Implementation |
|---|---|
| Locate | `src/locate.rs` handles the standard `<name>_Data\il2cpp_data\...` layout and a loose `GameAssembly.dll` + `global-metadata.dat` pair, and auto-scans common roots. |
| Metadata | `src/metadata.rs` parses the v27-31 header and every section. |
| Pair check | `src/registrations.rs` reads `typeDefinitionsSizesCount`/`typesCount` straight from the DLL and compares with the metadata before dumping. |
| Binary | `src/pe.rs` maps the PE32+ image. |
| Discovery | `src/registrations.rs` finds `Il2CppCodeRegistration` (module table signature) and `Il2CppMetadataRegistration` (twin-count signature), then decodes method pointers, types, field offsets, type sizes, generic instances. |
| Types | `src/types.rs` decodes `Il2CppType`, renders C# names including generics, resolves field offsets and default values. |
| SDK | `src/sdk.rs` writes the four output files. |
| UI | `src/ui.rs` banner/steps/keys with optional ANSI color. |

## Validated on this game

- `auto` run on the installed build (`D:\muv-luv`, 2026-11-26): metadata v31,
  152 images, 36,553 types, 242,947 methods; pair verified.
- `auto` run on the newer build (`GameAssembly.dll` 2026-12-02 +
  `global-metadata.dat` 2026-12-05): 36,560 types, 242,977 methods; pair verified.
- Field offsets match the parent project's verified table: `StatusView` `0x10`..`0x5C`,
  `PawnView` `0x10`..`0x34`, `PawnReceivedDamageEvent` `Pawn 0x18 / HpDamageAmount 0x20`
  / `Flags 0x28` / `SourcePawn 0x38`.
- Method mapping reproduces the documented shared slots
  (`PawnView.get_Id` == `StatusView.get_CurrentHp`).
- Enum values: `Teams.Player=1/Enemy=2`, `DamageFlags None=0..LinkedDamage=128`,
  `DamageTypes Physical=1/Energy=2`.

## Limits

- Metadata v27-31 and PE32+ (x64) only.
- Path/field offsets are backing-field based; nested generics can fall back to
  `GenericInst<n>` for a few exotic signatures.
- No DummyDll export and no custom-attribute decoding.
