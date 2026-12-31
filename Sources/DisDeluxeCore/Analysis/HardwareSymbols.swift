import Foundation

public enum HardwareTag: String, Codable, Sendable, CaseIterable, Hashable {
    case pureRAM = "Pure RAM"
    case blitter = "Blitter"
    case copper = "Copper"
    case paula = "Audio / Paula"
    case display = "Display"
    case inputCollision = "Input / Collision"
    case irqDMA = "IRQ / DMA"
    case trackloaderCIA = "Trackloader / CIA"
    case osLVO = "OS / LVO"
}

public enum HardwareSymbols {
    public static func isHardwareAddress(_ addr: UInt32) -> Bool {
        let masked = addr & 0x00FF_FFFF
        return (masked >= 0x00DF_F000 && masked <= 0x00DF_F1FF)
            || (masked >= 0x00BF_D000 && masked <= 0x00BF_EF01)
    }

    public static func customRegisterName(for offset: UInt16) -> String? {
        if (offset & 1) == 0 {
            return customRegisters[offset]
        }
        guard let base = customRegisters[offset & ~1] else { return nil }
        return "\(base)+1"
    }

    public static func name(forAddress address: UInt32) -> String? {
        let masked = address & 0x00FF_FFFF
        if masked >= 0x00DF_F000 && masked <= 0x00DF_F1FF {
            let off = UInt16(masked - 0x00DF_F000)
            return customRegisterName(for: off)
        }
        return ciaRegisters[masked]
    }

    public static func lvoName(forOffset offset: Int16) -> String? {
        knownLVOs[offset]
    }

    public static func lvoContextHint(forOffset offset: Int16) -> String? {
        lvoContextHints[offset]
    }

    public static func description(forAddress address: UInt32) -> String? {
        let masked = address & 0x00FF_FFFF
        if masked >= 0x00DF_F000 && masked <= 0x00DF_F1FF {
            let evenOff = UInt16((masked - 0x00DF_F000) & ~1)
            let isOdd = ((masked - 0x00DF_F000) & 1) != 0
            guard let desc = customDescriptions[evenOff] else {
                if evenOff >= 0x180 && evenOff <= 0x1BE {
                    let idx = (evenOff - 0x180) / 2
                    return "Palette color register \(idx) (12-bit RGB)"
                }
                if evenOff >= 0x0A0 && evenOff <= 0x0DF {
                    let ch = (evenOff - 0x0A0) / 0x10
                    return "Paula audio channel \(ch) register"
                }
                return nil
            }
            return isOdd ? "\(desc) (low byte)" : desc
        }
        return ciaDescriptions[masked]
    }

    public static func lvoDescription(forOffset offset: Int16) -> String? {
        lvoDescriptions[offset]
    }

    public static func tag(forAddress address: UInt32) -> HardwareTag? {
        let masked = address & 0x00FF_FFFF
        if masked >= 0x00DF_F000 && masked <= 0x00DF_F1FF {
            let off = (masked - 0x00DF_F000) & ~1
            switch off {
            case 0x004, 0x006: return .display
            case 0x00A, 0x00C, 0x00E, 0x012, 0x014, 0x016, 0x034, 0x098: return .inputCollision
            case 0x000, 0x002, 0x040...0x076: return .blitter
            case 0x020...0x026, 0x01A, 0x07E, 0x09E: return .trackloaderCIA
            case 0x02E, 0x080...0x08A: return .copper
            case 0x0A0...0x0DF: return .paula
            case 0x01C, 0x01E, 0x096, 0x09A, 0x09C: return .irqDMA
            case 0x08E...0x094, 0x0E0...0x11A, 0x120...0x1BE: return .display
            default: return .display
            }
        }
        if masked >= 0x00BF_D000 && masked <= 0x00BF_EF01 {
            if masked == 0x00BF_E001 || masked == 0x00BF_D000 {
                return .inputCollision
            }
            return .trackloaderCIA
        }
        return nil
    }

    public static let customRegisters: [UInt16: String] = [
        0x000: "BLTDDAT", 0x002: "DMACONR", 0x004: "VPOSR", 0x006: "VHPOSR",
        0x008: "DSKDATR", 0x00A: "JOY0DAT", 0x00C: "JOY1DAT", 0x00E: "CLXDAT",
        0x010: "ADKCONR", 0x012: "POT0DAT", 0x014: "POT1DAT", 0x016: "POTGOR",
        0x018: "SERDATR", 0x01A: "DSKBYTR", 0x01C: "INTENAR", 0x01E: "INTREQR",
        0x020: "DSKPTH", 0x022: "DSKPTL", 0x024: "DSKLEN", 0x026: "DSKDAT",
        0x028: "REFPTR", 0x02A: "VPOSW", 0x02C: "VHPOSW", 0x02E: "COPCON",
        0x030: "SERDAT", 0x032: "SERPER", 0x034: "POTGO", 0x036: "JOYTEST",
        0x038: "STREQU", 0x03A: "STRVBL", 0x03C: "STRHOR", 0x03E: "STRLONG",
        0x040: "BLTCON0", 0x042: "BLTCON1", 0x044: "BLTAFWM", 0x046: "BLTALWM",
        0x048: "BLTCPTH", 0x04A: "BLTCPTL", 0x04C: "BLTBPTH", 0x04E: "BLTBPTL",
        0x050: "BLTAPTH", 0x052: "BLTAPTL", 0x054: "BLTDPTH", 0x056: "BLTDPTL",
        0x058: "BLTSIZE", 0x05A: "BLTCON0L", 0x05C: "BLTSIZV", 0x05E: "BLTSIZH",
        0x060: "BLTCMOD", 0x062: "BLTBMOD", 0x064: "BLTAMOD", 0x066: "BLTDMOD",
        0x070: "BLTCDAT", 0x072: "BLTBDAT", 0x074: "BLTADAT",
        0x07E: "DSKSYNC",
        0x080: "COP1LCH", 0x082: "COP1LCL", 0x084: "COP2LCH", 0x086: "COP2LCL",
        0x088: "COPJMP1", 0x08A: "COPJMP2", 0x08C: "COPINS",
        0x08E: "DIWSTRT", 0x090: "DIWSTOP", 0x092: "DDFSTRT", 0x094: "DDFSTOP",
        0x096: "DMACON", 0x098: "CLXCON", 0x09A: "INTENA", 0x09C: "INTREQ",
        0x09E: "ADKCON",
        0x0A0: "AUD0LCH", 0x0A2: "AUD0LCL", 0x0A4: "AUD0LEN", 0x0A6: "AUD0PER", 0x0A8: "AUD0VOL", 0x0AA: "AUD0DAT",
        0x0B0: "AUD1LCH", 0x0B2: "AUD1LCL", 0x0B4: "AUD1LEN", 0x0B6: "AUD1PER", 0x0B8: "AUD1VOL", 0x0BA: "AUD1DAT",
        0x0C0: "AUD2LCH", 0x0C2: "AUD2LCL", 0x0C4: "AUD2LEN", 0x0C6: "AUD2PER", 0x0C8: "AUD2VOL", 0x0CA: "AUD2DAT",
        0x0D0: "AUD3LCH", 0x0D2: "AUD3LCL", 0x0D4: "AUD3LEN", 0x0D6: "AUD3PER", 0x0D8: "AUD3VOL", 0x0DA: "AUD3DAT",
        0x0E0: "BPL1PTH", 0x0E2: "BPL1PTL", 0x0E4: "BPL2PTH", 0x0E6: "BPL2PTL",
        0x0E8: "BPL3PTH", 0x0EA: "BPL3PTL", 0x0EC: "BPL4PTH", 0x0EE: "BPL4PTL",
        0x0F0: "BPL5PTH", 0x0F2: "BPL5PTL", 0x0F4: "BPL6PTH", 0x0F6: "BPL6PTL",
        0x100: "BPLCON0", 0x102: "BPLCON1", 0x104: "BPLCON2", 0x106: "BPLCON3",
        0x108: "BPL1MOD", 0x10A: "BPL2MOD",
        0x110: "BPL1DAT", 0x112: "BPL2DAT", 0x114: "BPL3DAT", 0x116: "BPL4DAT", 0x118: "BPL5DAT", 0x11A: "BPL6DAT",
        0x120: "SPR0PTH", 0x122: "SPR0PTL", 0x124: "SPR1PTH", 0x126: "SPR1PTL",
        0x128: "SPR2PTH", 0x12A: "SPR2PTL", 0x12C: "SPR3PTH", 0x12E: "SPR3PTL",
        0x130: "SPR4PTH", 0x132: "SPR4PTL", 0x134: "SPR5PTH", 0x136: "SPR5PTL",
        0x138: "SPR6PTH", 0x13A: "SPR6PTL", 0x13C: "SPR7PTH", 0x13E: "SPR7PTL",
        0x140: "SPR0POS", 0x142: "SPR0CTL", 0x144: "SPR0DATA", 0x146: "SPR0DATB",
        0x148: "SPR1POS", 0x14A: "SPR1CTL", 0x14C: "SPR1DATA", 0x14E: "SPR1DATB",
        0x150: "SPR2POS", 0x152: "SPR2CTL", 0x154: "SPR2DATA", 0x156: "SPR2DATB",
        0x158: "SPR3POS", 0x15A: "SPR3CTL", 0x15C: "SPR3DATA", 0x15E: "SPR3DATB",
        0x160: "SPR4POS", 0x162: "SPR4CTL", 0x164: "SPR4DATA", 0x166: "SPR4DATB",
        0x168: "SPR5POS", 0x16A: "SPR5CTL", 0x16C: "SPR5DATA", 0x16E: "SPR5DATB",
        0x170: "SPR6POS", 0x172: "SPR6CTL", 0x174: "SPR6DATA", 0x176: "SPR6DATB",
        0x178: "SPR7POS", 0x17A: "SPR7CTL", 0x17C: "SPR7DATA", 0x17E: "SPR7DATB",
        0x180: "COLOR00", 0x182: "COLOR01", 0x184: "COLOR02", 0x186: "COLOR03",
        0x188: "COLOR04", 0x18A: "COLOR05", 0x18C: "COLOR06", 0x18E: "COLOR07",
        0x190: "COLOR08", 0x192: "COLOR09", 0x194: "COLOR10", 0x196: "COLOR11",
        0x198: "COLOR12", 0x19A: "COLOR13", 0x19C: "COLOR14", 0x19E: "COLOR15",
        0x1A0: "COLOR16", 0x1A2: "COLOR17", 0x1A4: "COLOR18", 0x1A6: "COLOR19",
        0x1A8: "COLOR20", 0x1AA: "COLOR21", 0x1AC: "COLOR22", 0x1AE: "COLOR23",
        0x1B0: "COLOR24", 0x1B2: "COLOR25", 0x1B4: "COLOR26", 0x1B6: "COLOR27",
        0x1B8: "COLOR28", 0x1BA: "COLOR29", 0x1BC: "COLOR30", 0x1BE: "COLOR31",
        0x1DC: "BEAMCON0"
    ]

    public static let ciaRegisters: [UInt32: String] = [
        0x00BF_E001: "CIAAPRA", 0x00BF_E101: "CIAAPRB", 0x00BF_E201: "CIAADDRA", 0x00BF_E301: "CIAADDRB",
        0x00BF_E401: "CIAATALO", 0x00BF_E501: "CIAATAHI", 0x00BF_E601: "CIAATBLO", 0x00BF_E701: "CIAATBHI",
        0x00BF_E801: "CIAATODLOW", 0x00BF_E901: "CIAATODMID", 0x00BF_EA01: "CIAATODHI",
        0x00BF_EC01: "CIAASDR", 0x00BF_ED01: "CIAAICR", 0x00BF_EE01: "CIAACRA", 0x00BF_EF01: "CIAACRB",
        0x00BF_D000: "CIABPRA", 0x00BF_D100: "CIABPRB", 0x00BF_D200: "CIABDDRA", 0x00BF_D300: "CIABDDRB",
        0x00BF_D400: "CIABTALO", 0x00BF_D500: "CIABTAHI", 0x00BF_D600: "CIABTBLO", 0x00BF_D700: "CIABTBHI",
        0x00BF_D800: "CIABTODLOW", 0x00BF_D900: "CIABTODMID", 0x00BF_DA00: "CIABTODHI",
        0x00BF_DC00: "CIABSDR", 0x00BF_DD00: "CIABICR", 0x00BF_DE00: "CIABCRA", 0x00BF_DF00: "CIABCRB"
    ]

    public static let knownLVOs: [Int16: String] = [
        -30: "Supervisor",
        -36: "Close",
        -42: "Read",
        -48: "Write",
        -120: "Disable",
        -126: "Enable",
        -132: "Forbid",
        -138: "Permit",
        -198: "AllocMem",
        -204: "AllocAbs",
        -210: "FreeMem",
        -222: "LoadView",
        -228: "WaitBlit",
        -270: "WaitTOF",
        -294: "FindTask",
        -306: "SetSignal",
        -318: "Wait",
        -324: "Signal",
        -396: "OpenOldLibrary",
        -414: "CloseLibrary",
        -444: "OpenDevice",
        -450: "CloseDevice",
        -456: "DoIO",
        -462: "SendIO",
        -474: "WaitIO",
        -552: "OpenLibrary"
    ]

    public static let lvoContextHints: [Int16: String] = [
        -30: "exec: Supervisor / dos: Open",
        -198: "exec: AllocMem / dos: Delay",
        -456: "exec: DoIO / graphics: OwnBlitter",
        -462: "exec: SendIO / graphics: DisownBlitter"
    ]

    private static let customDescriptions: [UInt16: String] = [
        0x002: "DMA control and Blitter busy status (read)",
        0x004: "Vertical beam position high bits & LOF (PAL/NTSC)",
        0x006: "Vertical and horizontal beam position (timing / RNG)",
        0x00A: "Joystick/mouse port 0 counters",
        0x00C: "Joystick/mouse port 1 counters",
        0x00E: "Sprite and playfield collision status (cleared on read)",
        0x016: "Pot port / right mouse button state (read)",
        0x01A: "Disk DMA data byte & sync status",
        0x01C: "Interrupt enable bits (read)",
        0x01E: "Interrupt request bits (read; bit 5 = VERTB)",
        0x020: "Disk DMA buffer pointer (high)",
        0x022: "Disk DMA buffer pointer (low)",
        0x024: "Disk DMA length and write flag",
        0x02E: "Copper control register (CDANG)",
        0x034: "Pot port direction and output",
        0x040: "Blitter control 0 (minterm, shifts, DMA enables)",
        0x042: "Blitter control 1 (line mode, fill, B shift)",
        0x058: "Blitter size and start trigger",
        0x07E: "Disk MFM sync pattern (typically $4489)",
        0x080: "Copper list 1 pointer (high)",
        0x082: "Copper list 1 pointer (low)",
        0x084: "Copper list 2 pointer (high)",
        0x086: "Copper list 2 pointer (low)",
        0x088: "Strobe to restart Copper list 1",
        0x08A: "Strobe to restart Copper list 2",
        0x08E: "Display window start (VSTRT/HSTRT)",
        0x090: "Display window stop (VSTOP/HSTOP)",
        0x092: "Bitplane DMA data fetch start",
        0x094: "Bitplane DMA data fetch stop",
        0x096: "DMA control write (bit 15 = set/clear)",
        0x098: "Collision control mask",
        0x09A: "Interrupt enable write (bit 15 = set/clear)",
        0x09C: "Interrupt request write (bit 15 = set/clear)",
        0x09E: "Audio, disk, and UART control",
        0x100: "Bitplane control 0 (depth, hires, interlace, HAM)",
        0x102: "Bitplane control 1 (horizontal scroll delays)",
        0x104: "Bitplane control 2 (sprite/playfield priority)",
        0x108: "Odd bitplane modulo",
        0x10A: "Even bitplane modulo",
        0x1DC: "Beam counter control (ECS/AGA PAL/NTSC switch)"
    ]

    private static let ciaDescriptions: [UInt32: String] = [
        0x00BF_E001: "CIA-A Port A (fire/LMB bits 6-7, LED/overlay bit 0)",
        0x00BF_E101: "CIA-A Port B (parallel port)",
        0x00BF_ED01: "CIA-A interrupt control register",
        0x00BF_D000: "CIA-B Port A (serial control, disk busy)",
        0x00BF_D100: "CIA-B Port B (floppy motor, drive select, step/dir)",
        0x00BF_DD00: "CIA-B interrupt control register"
    ]

    private static let lvoDescriptions: [Int16: String] = [
        -30: "Execute function in supervisor mode (exec) / Open file (dos)",
        -120: "Disable interrupts",
        -126: "Re-enable interrupts",
        -132: "Forbid task switching",
        -138: "Permit task switching",
        -198: "Allocate memory block (exec) / Delay (dos)",
        -204: "Allocate memory at absolute address",
        -210: "Free allocated memory block",
        -222: "Install Intuition/graphics View",
        -228: "Wait for Blitter idle",
        -270: "Wait for top of video frame",
        -294: "Locate task by name",
        -414: "Close library",
        -444: "Open device",
        -450: "Close device",
        -456: "Synchronous I/O request (exec) / OwnBlitter (graphics)",
        -462: "Asynchronous I/O request (exec) / DisownBlitter (graphics)",
        -474: "Wait for asynchronous I/O completion",
        -552: "Open library with version"
    ]
}
