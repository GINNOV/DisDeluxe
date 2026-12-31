# DisDeluxe surface contract

## Purpose

DisDeluxe is a dark, tool-like native macOS workbench for measured MC68000 reverse engineering on Amiga targets. Target images remain immutable; every annotation, region override, label, and comment lives in a non-destructive project overlay verified against bit-exact `vasmm68k_mot -no-opt` round-trip builds.

## Visual tokens

- Surface: dark navy/indigo tool chrome with deep black/navy monospaced listing, hex, and diff wells.
- Primary accent: cyan for active selection, navigation links, and live tool state.
- Secondary accent: orange for warnings, unresolved indirect transfers, non-canonical encodings, and in-flight verification.
- Status: green for bit-exact round-trip matches; red for byte mismatches or invalid checksums; secondary system color for supporting labels and addresses.
- Typography: system text for chrome and inspectors; monospaced system text for addresses, opcodes, disassembly, hex dumps, and diffs.
- Rhythm: 8-point spacing, compact bordered controls, rounded rectangles for grouped inspector sections.

## Copy hygiene

- Use concise human labels (`Byte-exact match`, `Code`, `Data`, `Copper list`, `Audio / Paula`).
- Do not expose raw internal enum names or debug identifiers in UI chrome.
- Do not append `(optional)` markers to form labels.
- No filler subtitles or descriptions that restate clear labels.

## Interaction rules

- Reclassifying any region (`C`, `D`, `T`, `J`, `P`) never deletes labels, comments, or banners; orphaned annotations are surfaced in Issues and remain anchored by absolute address.
- Clicking a round-trip mismatch or xref jumps the listing and hex views directly to that address and pushes navigation history (`Esc` to pop).
- Verification runs off the main thread and preserves full raw `vasm` diagnostics when a build fails.
