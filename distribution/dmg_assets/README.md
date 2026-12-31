# DisDeluxe

Native macOS measured MC68000 reverse-engineering workbench for the Commodore Amiga — non-destructive config-driven round-trip disassembly (IRA `.cnf`), `vasmm68k_mot -no-opt` verification, semantic anchors, transitive `hwscan`, Copper list analysis, live vAmiga RPC debugging, RAM diffing, and suite handoff to **AmigaPlayground**, **RipDeluxe**, and **ADFinder**.

## Install

1. Drag **DisDeluxe.app** to **Applications**.
2. Open the app once to launch the workbench and enable built-in Sparkle updates (**DisDeluxe → Check for Updates…**).
3. Drag and drop any `.adf`, HUNK executable, raw `.bin`, `.uss` snapshot, or AREK `bpstate` folder into the window.

## Quarantine flag

Unsigned builds may be blocked by Gatekeeper. Remove the quarantine attribute:

```bash
xattr -rc /Applications/DisDeluxe.app
```

Or use [Sentinel](https://github.com/alienator88/Sentinel) to unquarantine visually (do not self-sign).

## Headless MCP Server (16 Tools)

Connect AI coding agents directly without opening a window:

```bash
codex mcp add disdeluxe -- "/Applications/DisDeluxe.app/Contents/MacOS/DisDeluxe" --mcp-server
```

DisDeluxe never distributes copyrighted game disks or ROM images.
