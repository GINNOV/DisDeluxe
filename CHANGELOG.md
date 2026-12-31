# Changelog

## 1.0.0 (Build 1) — 2026-12-31

### Added
- **Multi-Format Amiga Inputs (`DisDeluxeCore`):** Pure Swift loaders for `.adf` (DD/HD bootblock checksum, OFS/FFS traversal, per-track Shannon entropy, mirrored-track detection, NDOS slicing), AmigaDOS `HUNK` executables (`RELOC32`/`RELOC32SHORT`/`SYMBOL`), raw load-at-address binaries with embedded signature scanning (`FORM`, `HUNK`, `$44894489`, packers), AREK `bpstate` snapshots, and uncompressed UAE `.uss` snapshots.
- **Native MC68000 Decoder & Bit-Exact Round-Trip:** Full opcode groups `0x0`–`0xF` with exact EA legality, explicit `0(aN)` / `.w` / `.l`, reversed `MOVEM` pre-decrement masks, branch `.s`/`.w` fidelity, non-canonical `dc.w` fallback, and one-click `vasmm68k_mot -no-opt` SHA-256 verification with line-mapped byte mismatch diffs.
- **Non-Destructive Config & IRA `.cnf` Bridge:** `.disdeluxe` JSON project bundle preserving labels, comments, and banners across region reclassifications (`Code`/`Data`/`Text`/`Jump Table`/`Copper List`/`Struct`/`Embedded Hunk`), plus two-way IRA `.cnf` import/export.
- **Auto-Labeling, Semantic Anchors & Transitive `hwscan`:** Full `$DFF000..$DFF1FF` odd-byte custom chip support, CIA-A/B registers, Kickstart LVOs with disambiguation hints, per-block constant address-register tracking, semantic anchor index (`VPOSR`, `VHPOSR`, `AUDx`, `COPxLC`, `CLXDAT`, `JOYxDAT`, `INTREQR`, Blitter, disk sync, LVOs), cycle-safe transitive `hwscan`, Call Graph view, indirect-call resolver UI, and Copper list analyzer with RGB12 palette swatches.
- **Measured vAmiga RPC Bridge & RAM Diff:** POSIX TCP JSON-RPC 2.0 `retroshell` client with `vAmiga.ini` backup/restore, serialized console drawer, clickable `PC`, `BPStateWriter`, and RAM Diff viewer correlating changed bytes back to labels and code xrefs.
- **Suite Handoff & 16-Tool Headless MCP Server (`--mcp-server`):** Export standalone buildable `.s` files for **AmigaPlayground**, raw slices + `.rip-manifest.json` hints for **RipDeluxe**, reveal sources in **ADFinder**, and expose 16 JSON-RPC 2.0 MCP tools plus the `disdeluxe` CLI.
- **Sparkle 2 Auto-Updates:** Integrated EdDSA-signed update checking via `appcast.xml` and universal (`arm64` + `x86_64`) DMG packaging.
