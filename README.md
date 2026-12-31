# DisDeluxe

Native macOS SwiftUI measured 68k reverse-engineering workbench for the GINNOV Amiga Suite (`ADFinder`, `PixDeluxe`, `AuDeluxe`, `AmigaROMExplorer`, `AmigaPlayground`, `swiftlibIFF`, and `RipDeluxe`).

DisDeluxe combines non-destructive config-driven round-trip disassembly (IRA `.cnf` / *Aira Force* style) with strict measurement-first instrumentation (AREK `bpstate`, UAE `.uss` snapshots, live vAmiga RPC debugging, RAM diffing, semantic anchors, transitive `hwscan`, Copper analysis, and bit-exact `vasmm68k_mot -no-opt` verification).

## Requirements

- macOS 15.0+
- Xcode 16+ / Swift 6.0+
- Optional for round-trip verification: `/usr/local/bin/vasmm68k_mot`
- Optional for live debugging: `/Applications/vAmiga.app` (RetroShell RPC port `8081`)
- Optional for regenerating `DisDeluxe.xcodeproj`: `xcodegen`

## Build & Test

```bash
# Run core tests (skips optional local game-fixture integration tests)
swift test

# Run core tests including local amegas-re integration fixtures
DISDELUXE_AMEGAS_RE_PATH=/Volumes/AIWork/SideProjects/OpenSource/amegas-re swift test

# Generate Xcode project and build the macOS app
xcodegen generate
xcodebuild -project DisDeluxe.xcodeproj -scheme DisDeluxe -configuration Debug -derivedDataPath .build/XcodeDerivedData build
```

No copyrighted ROMs or game binaries are committed to this repository. Integration tests gated on `DISDELUXE_AMEGAS_RE_PATH` skip cleanly when the environment variable is unset.

## Headless MCP Server (16 Tools)

DisDeluxe embeds a zero-dependency stdio JSON-RPC 2.0 MCP server compatible with Claude and Codex:

```bash
codex mcp add disdeluxe -- "/Applications/DisDeluxe.app/Contents/MacOS/DisDeluxe" --mcp-server
```

Tools: `inventory_input`, `disassemble_range`, `reclassify_region`, `set_label`, `set_comment`, `verify_roundtrip`, `import_ira_config`, `export_ira_config`, `search_anchors`, `hwscan_summary`, `xrefs`, `resolve_indirect`, `disassemble_copper`, `vamiga_run_probe`, `ram_diff`, `export_handoff`.

## CLI

```bash
disdeluxe inventory <path> [--base 0x30000]
disdeluxe disasm <path> [--base 0x30000] [--entry 0x30040] [--start 0x30040] [--end 0x30080] [--project foo.disdeluxe] [--cnf foo.cnf]
disdeluxe verify <path> [--base 0x30000] [--entry 0x30040] [--project foo.disdeluxe] [--cnf foo.cnf] [--vasm /usr/local/bin/vasmm68k_mot]
disdeluxe anchors <path> [--base 0x30000] [--entry 0x30040] [--category <name>]
disdeluxe hwscan <path> [--base 0x30000] [--entry 0x30040] [--pure-ram]
disdeluxe copper <path> [--base 0x30000] [--entry 0x30040] [--addr 0x3013a]
disdeluxe ramdiff <baseline> <compare> [--base 0x0] [--project foo.disdeluxe]
disdeluxe handoff <playground|ripdeluxe> <path> --out <dir> [--base 0x30000] [--entry 0x30040] [--addr 0x30040] [--len 4096]
disdeluxe --mcp-server
```
