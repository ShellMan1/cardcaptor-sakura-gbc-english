#!/usr/bin/env python3
"""Reproducible builder for the Cardcaptor Sakura GBC Rev 2 English translation.

Input : rom/ccs_rev2.gbc (never modified), data/english_engine.json,
        data/translation_records.json, script/batches/*.json,
        script/misc_translations.json
Output: output/ccs_rev2_en.gbc, output/ccs_rev2_en.ips, output/ccs_rev2_en.bps

Run from the repository root: python3 tools/build_rev2.py
"""
import glob, hashlib, json, os, struct, sys, zlib

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = lambda *a: os.path.join(ROOT, *a)
SRC_SHA1 = "a53e7f8d95375aea144e870977b0966cc1fd4b94"

# Rev 0 -> Rev 2 relocations (verified by disassembly in Phase 1 / Phase 2)
REV2_VBLANK, REV2_STAT, REV2_TIMER = 0x02D2, 0x0306, 0x03D6
REV2_TEXT_HOOK, REV2_JP_PATH, REV2_CTRL, REV2_FARCALL = 0x164A, 0x164F, 0x1B3B, 0x0CE1
REV2_SFX, REV2_TEXTSTEP = 0x117B, 0x29FF          # Bank 20 callees
REV0_BANK0_ADDRS = {0x02C9: "Rev0 VBlank", 0x02FD: "Rev0 STAT", 0x031E: "Rev0 Timer",
                    0x1597: "Rev0 JP char path", 0x1A83: "Rev0 control handler",
                    0x0C29: "Rev0 far call", 0x10C3: "Rev0 text blip SFX", 0x293B: "Rev0 text step"}
STORY_BANKS = [0x21] + list(range(0x23, 0x40))
CARD_BASE, CARD_SLOTS = 0xCE19, 27

log = []
def say(s):
    print(s); log.append(s)

# ---------------------------------------------------------------- patches
def ips_records():
    with open(P("data/translation_records.json"), encoding="utf-8") as f:
        return json.load(f)

def expansion_data():
    """Reconstruct the translation engine banks in memory; no binary is distributed."""
    with open(P("data/english_engine.json"), encoding="utf-8") as f:
        doc = json.load(f)
    exp = bytearray(b"\xFF" * 0xC000)
    for block in doc["blocks"]:
        off = block["offset"] - 0x80000
        data = bytes.fromhex(block["data"])
        exp[off:off + len(data)] = data
    return bytes(exp)

def rec_bytes(recs, off):
    for o, l, t, d in recs:
        if o == off:
            return bytes.fromhex(d)
    raise KeyError(hex(off))

def disasm_spans(code, base_cpu):
    """Linear SM83 disassembly -> list of (cpu, bytes, text). Falls back to db if mgbdis missing."""
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "mgbdis"))
        from instruction_set import instructions, cb_instructions
    except Exception:
        return [(base_cpu + i, code[i:i+1], "db") for i in range(len(code))]
    out, o = [], 0
    while o < len(code):
        cpu = base_cpu + o
        op = code[o]
        if op == 0xCB:
            txt, ln = cb_instructions[code[o+1]], 2
        else:
            txt, ln = instructions.get(op, "db $%02x" % op), 1
            if "d16" in txt or "a16" in txt:
                v = code[o+1] | code[o+2] << 8; ln = 3
                txt = txt.replace("d16", "$%04x" % v).replace("a16", "$%04x" % v)
            elif "pc+r8" in txt:
                r = code[o+1]; r = r - 256 if r > 127 else r; ln = 2
                txt = txt.replace("pc+r8", "$%04x" % ((cpu + 2 + r) & 0xFFFF))
            elif "d8" in txt or "a8" in txt or "r8" in txt:
                v = code[o+1]; ln = 2
                txt = txt.replace("d8", "$%02x" % v).replace("a8", "$%02x" % v).replace("r8", "$%02x" % v)
        out.append((cpu, bytes(code[o:o+ln]), txt))
        o += ln
    return out

def relocate_block(rev0, base_cpu, reloc, name, code_len=None):
    """Replace 16-bit operands at given instruction addresses; return (new, report)."""
    new = bytearray(rev0)
    clen = len(rev0) if code_len is None else code_len
    ins = disasm_spans(rev0[:clen], base_cpu)
    report = []
    starts = {cpu: (b, t) for cpu, b, t in ins}
    for addr, target in reloc.items():
        if addr not in starts:
            raise SystemExit("%s: relocation address %04X is not an instruction start" % (name, addr))
        b, t = starts[addr]
        if len(b) != 3:
            raise SystemExit("%s: %04X is not a 3-byte instruction" % (name, addr))
        old = b[1] | b[2] << 8
        new[addr - base_cpu + 1] = target & 0xFF
        new[addr - base_cpu + 2] = target >> 8
        report.append((addr, t, old, target))
    # instruction-by-instruction comparison
    ins2 = disasm_spans(bytes(new[:clen]), base_cpu)
    if rev0[clen:] != bytes(new[clen:]):
        raise SystemExit("%s: data after code changed" % name)
    if [c for c, _, _ in ins] != [c for c, _, _ in ins2]:
        raise SystemExit("%s: instruction boundaries changed" % name)
    changed = []
    for (c, b1, t1), (_, b2, t2) in zip(ins, ins2):
        if b1 != b2:
            changed.append(c)
            if c not in reloc:
                raise SystemExit("%s: unexpected change at %04X" % (name, c))
            # opcode and relative structure must be identical; only operand differs
            if b1[0] != b2[0]:
                raise SystemExit("%s: opcode changed at %04X" % (name, c))
    if sorted(changed) != sorted(reloc):
        raise SystemExit("%s: not every relocation applied: %s vs %s" % (name, changed, list(reloc)))
    lines = ["%s: %d instructions compared with Rev 0; %d relocated" % (name, len(ins), len(changed))]
    for addr, t, old, target in report:
        lines.append("    %04X  %-16s $%04X -> $%04X" % (addr, t, old, target))
    return bytes(new), lines, ins2

def leftover_rev0(code, base_cpu, label):
    bad = []
    for cpu, b, t in disasm_spans(code, base_cpu):
        if len(b) == 3 and b[0] in (0xC3, 0xCD, 0xC2, 0xCA, 0xD2, 0xDA, 0xC4, 0xCC, 0xD4, 0xDC,
                                   0x01, 0x11, 0x21, 0x31, 0xEA, 0xFA):
            v = b[1] | b[2] << 8
            if v in REV0_BANK0_ADDRS:
                bad.append("%s %04X %s (%s)" % (label, cpu, t, REV0_BANK0_ADDRS[v]))
    return bad

# ---------------------------------------------------------------- text encoding
def encode_story(en):
    out = bytearray()
    i = 0
    while i < len(en):
        if en.startswith("[BR]", i):
            out.append(0xC2); i += 4; continue
        if en.startswith("[PAGE]", i) or en.startswith("{C3}", i) or en.startswith("{C6}", i):
            raise ValueError("page-break markup is not supported by the builder yet: %r" % en)
        ch = en[i]
        if not (0x20 <= ord(ch) <= 0x7E):
            raise ValueError("non-ASCII character %r in %r" % (ch, en))
        out.append(ord(ch)); i += 1
    while out.endswith(b"\xc2\xc2"):
        out.pop()
    if not out.endswith(b"\xc2"):
        out.append(0xC2)
    return bytes(out)

def sjis_fullwidth(s):
    out = bytearray()
    for ch in s:
        if ch == " ": out += b"\x81\x40"
        elif "0" <= ch <= "9": out += bytes([0x82, 0x4F + ord(ch) - 0x30])
        elif "A" <= ch <= "Z": out += bytes([0x82, 0x60 + ord(ch) - 0x41])
        elif "a" <= ch <= "z": out += bytes([0x82, 0x81 + ord(ch) - 0x61])
        else: raise ValueError("cannot encode %r as Shift-JIS fullwidth" % ch)
    return bytes(out)

def center_slot(s, width=16):
    enc = sjis_fullwidth(s)
    if len(enc) > width:
        raise ValueError("%r too long for slot" % s)
    pad = width - len(enc)
    left = (pad // 4) * 2
    return b"\x81\x40" * (left // 2) + enc + b"\x81\x40" * ((pad - left) // 2)

# ---------------------------------------------------------------- patch formats
def make_ips(src, dst):
    """IPS from src to dst (dst may be larger). Records avoid the 'EOF' offset."""
    out = bytearray(b"PATCH")
    n = len(dst)
    i = 0
    def chunk(off):
        # bytes beyond the source are treated as 00 (IPS appliers extend with 00),
        # so every 0xFF filler byte in the expanded area is written explicitly
        return src[off] if off < len(src) else 0x00
    while i < n:
        if dst[i] == chunk(i):
            i += 1; continue
        j = i
        same = 0
        while j < n and same < 6 and j - i < 0xFFFF:
            same = same + 1 if dst[j] == chunk(j) else 0
            j += 1
        j -= same
        start = i
        if start == 0x454F46:
            start -= 1  # include previous byte so the offset is not 'EOF'
        data = bytes(dst[start:j])
        if len(set(data)) == 1 and len(data) > 3:
            out += start.to_bytes(3, "big") + b"\x00\x00" + len(data).to_bytes(2, "big") + data[:1]
        else:
            out += start.to_bytes(3, "big") + len(data).to_bytes(2, "big") + data
        i = j
    out += b"EOF"
    return bytes(out)

def apply_ips(src, patch):
    assert patch[:5] == b"PATCH"
    rom = bytearray(src)
    p = 5
    end = len(patch) - 3
    if len(patch) >= 6 and patch[-4] == 0:
        pass
    while p < end:
        off = int.from_bytes(patch[p:p+3], "big"); p += 3
        ln = int.from_bytes(patch[p:p+2], "big"); p += 2
        if ln == 0:
            rl = int.from_bytes(patch[p:p+2], "big"); v = patch[p+2]; p += 3
            data = bytes([v]) * rl
        else:
            data = patch[p:p+ln]; p += ln
        if off + len(data) > len(rom):
            rom += b"\x00" * (off + len(data) - len(rom))
        rom[off:off+len(data)] = data
    # optional 3-byte truncation extension
    if p + 3 == len(patch):
        size = int.from_bytes(patch[p:p+3], "big")
        rom = rom[:size]
    return bytes(rom)

def bps_varint(n):
    out = bytearray()
    while True:
        x = n & 0x7F
        n >>= 7
        if n == 0:
            out.append(0x80 | x); break
        out.append(x); n -= 1
    return bytes(out)

def make_bps(src, dst):
    """Linear BPS: SourceRead where equal, TargetRead for changed runs."""
    out = bytearray(b"BPS1")
    out += bps_varint(len(src)) + bps_varint(len(dst)) + bps_varint(0)
    n = len(dst)
    i = 0
    eq = lambda k: k < len(src) and src[k] == dst[k]
    while i < n:
        j = i
        if eq(i):
            while j < n and eq(j): j += 1
            out += bps_varint(((j - i - 1) << 2) | 0)
        else:
            while j < n and not eq(j): j += 1
            out += bps_varint(((j - i - 1) << 2) | 1) + dst[i:j]
        i = j
    out += struct.pack("<III", zlib.crc32(src), zlib.crc32(dst), 0)
    out[-4:] = struct.pack("<I", zlib.crc32(bytes(out[:-4])))
    return bytes(out)

def bps_read_varint(p, i):
    data, shift = 0, 1
    while True:
        x = p[i]; i += 1
        data += (x & 0x7F) * shift
        if x & 0x80: return data, i
        shift <<= 7; data += shift

def apply_bps(src, patch):
    assert patch[:4] == b"BPS1"
    i = 4
    ssz, i = bps_read_varint(patch, i)
    tsz, i = bps_read_varint(patch, i)
    msz, i = bps_read_varint(patch, i)
    i += msz
    end = len(patch) - 12
    out = bytearray(); o = 0; src_rel = tgt_rel = 0
    while i < end:
        d, i = bps_read_varint(patch, i)
        cmd, ln = d & 3, (d >> 2) + 1
        if cmd == 0:
            out += src[o:o+ln]
        elif cmd == 1:
            out += patch[i:i+ln]; i += ln
        elif cmd == 2:
            d, i = bps_read_varint(patch, i)
            src_rel += (-1 if d & 1 else 1) * (d >> 1)
            out += src[src_rel:src_rel+ln]; src_rel += ln
        else:
            d, i = bps_read_varint(patch, i)
            tgt_rel += (-1 if d & 1 else 1) * (d >> 1)
            for _ in range(ln):
                out.append(out[tgt_rel]); tgt_rel += 1
        o += ln
    scrc, tcrc, pcrc = struct.unpack("<III", patch[-12:])
    assert zlib.crc32(src) == scrc and zlib.crc32(bytes(out)) == tcrc
    assert zlib.crc32(patch[:-4]) == pcrc and len(out) == tsz
    return bytes(out)

# ---------------------------------------------------------------- checksums
def fix_checksums(rom):
    h = 0
    for i in range(0x134, 0x14D):
        h = (h - rom[i] - 1) & 0xFF
    rom[0x14D] = h
    g = (sum(rom) - rom[0x14E] - rom[0x14F]) & 0xFFFF
    rom[0x14E] = g >> 8; rom[0x14F] = g & 0xFF

# ---------------------------------------------------------------- build
def build():
    src = open(P("rom/ccs_rev2.gbc"), "rb").read()
    sha1 = hashlib.sha1(src).hexdigest()
    if sha1 != SRC_SHA1 or len(src) != 0x80000:
        raise SystemExit("Source ROM mismatch: sha1 %s size %d" % (sha1, len(src)))
    say("Source ROM OK: sha1 %s, %d bytes, cart type %02X (MBC3+TIMER+RAM+BATT), ROM size %02X"
        % (sha1, len(src), src[0x147], src[0x148]))
    exp = expansion_data()
    recs = ips_records()
    rom = bytearray(src) + b"\xFF" * 0x80000
    rom[0x148] = 0x05

    # expansion banks
    b20 = exp[0x0000:0x4000]
    b20_new, lines, _ = relocate_block(b20, 0x4000, {0x4051: REV2_SFX, 0x4112: REV2_TEXTSTEP}, "Bank 20 VWF renderer", 0x222)
    for l in lines: say(l)
    rom[0x80000:0x84000] = b20_new
    rom[0x88000:0x8C000] = exp[0x8000:0xC000]
    say("Copied Bank 20 (relocated) and Bank 22 (Bank 07 redirect data) from expansion image")

    # interrupt vectors + wrappers
    for vec, tgt in ((0x42, 0x3E00), (0x4A, 0x3E23), (0x52, 0x3E38)):
        if rom[vec] != 0xCD:
            raise SystemExit("vector %02X is not a call" % vec)
        rom[vec:vec+3] = bytes([0xC3, tgt & 0xFF, tgt >> 8])
    if any(rom[0x3E00:0x3E57]):
        raise SystemExit("0x3E00 free space not empty")
    W, lines, _ = relocate_block(rec_bytes(recs, 0x3E00), 0x3E00,
                                 {0x3E13: REV2_VBLANK, 0x3E28: REV2_STAT, 0x3E3D: REV2_TIMER},
                                 "Interrupt wrappers 0x3E00")
    for l in lines: say(l)
    rom[0x3E00:0x3E00 + len(W)] = W

    # text hook stub
    S, lines, _ = relocate_block(rec_bytes(recs, 0x3FC0), 0x3FC0,
                                 {0x3FC6: REV2_JP_PATH, 0x3FD3: REV2_CTRL, 0x3FE7: REV2_FARCALL,
                                  0x3FED: REV2_CTRL, 0x3FF5: REV2_FARCALL}, "Text hook stub 0x3FC0")
    for l in lines: say(l)
    if any(b not in (0, 0xFF) for b in rom[0x3FC0:0x3FC0 + len(S)]):
        raise SystemExit("0x3FC0 free space not empty")
    rom[0x3FC0:0x3FC0 + len(S)] = S
    hook = bytes(rom[REV2_TEXT_HOOK:REV2_TEXT_HOOK + 5])
    if hook != bytes([0xFE, 0xC0, 0xD2, 0x3B, 0x1B]):
        raise SystemExit("Rev 2 text hook bytes unexpected: %s" % hook.hex())
    rom[REV2_TEXT_HOOK:REV2_TEXT_HOOK + 5] = bytes([0xC3, 0xC0, 0x3F, 0x00, 0x00])
    say("Text hook %04X: %s -> c3 c0 3f 00 00 (jp $3FC0; nop; nop)" % (REV2_TEXT_HOOK, hook.hex(" ")))

    # verified non-story edits at identical offsets
    applied = {}
    for o, l, t, d in recs:
        bank = o // 0x4000
        ok = ((bank == 1 and (0x41AD <= o <= 0x41CD or 0x54A7 <= o <= 0x56B5 or 0x6680 <= o < 0x6743))
              or (bank == 2 and 0xA3F9 <= o <= 0xA407)
              or (bank == 7)
              or (bank == 0x14))
        if ok:
            data = bytes.fromhex(d)
            rom[o:o+len(data)] = data
            applied[bank] = applied.get(bank, 0) + 1
    say("Applied verified non-story IPS records by bank: %s" % {"%02X" % k: v for k, v in sorted(applied.items())})
    say("Rev 2 0x2AD8/0x2AE6 left untouched: %s / %s" % (rom[0x2AD8:0x2AD9].hex(), rom[0x2AE6:0x2AE8].hex()))

    # ---- UI fix: Set Clock screen (hardware: "SETCLOKYR / 2025RM / 12DH31XZ / 18J31U")
    # The label string at 01:41AC is rendered into sprite tiles C0.. in order, but a repeated
    # character reuses its earlier tile.  The Rev 0 patch bytes were written for Rev 0's layout;
    # here the Rev 2 sprite list at 01:53EC is retargeted so every position shows the right glyph.
    CLOCK_STR = 0x41AC
    clock_jp = bytes.fromhex("82c682af82a282f082a082ed82b982c482cb82cb82f182aa82c282c982bf8e9e95aa")
    clock_old = bytes.fromhex("8272826482738262826b826e826a82788271826c826382678277827982698275826c")
    # Spaces are skipped by the glyph loader (they allocate no tile), and a repeated
    # character reuses its earlier tile.  Digits are loaded right after the label tiles,
    # so the label must allocate exactly 16 unique tiles (C0-CF) for digits to land at D0.
    # Dummy letters X Z J W occupy the repeated-letter slots and are never displayed.
    clock_new = sjis_fullwidth("SETCLOXKYRMZDJHWS")
    assert len(clock_new) == 34
    cur = bytes(rom[CLOCK_STR:CLOCK_STR + 34])
    if cur not in (clock_jp, clock_old):
        raise SystemExit("clock string unexpected: %s" % cur.hex())
    rom[CLOCK_STR:CLOCK_STR + 34] = clock_new
    # sprite list: count byte, then (y, x, tile, attr) entries
    CLOCK_SPR = 0x53EC
    if rom[CLOCK_SPR] != 0x11:
        raise SystemExit("clock sprite list count unexpected")
    tiles_old = [0xC0,0xC1,0xC2,0xC3,0xC4,0xC5,0xC6,0xC7,0xC8, 0xC8,0xC9, 0xCA,0xCB, 0xCC,0xCD, 0xCE, 0xCF]
    # header S E T _ C L O C K ; YR ; MO ; DD ; H ; M   (FF = blank sprite tile for the space)
    tiles_new = [0xC0,0xC1,0xC2,0xFF,0xC3,0xC4,0xC5,0xC3,0xC7, 0xC8,0xC9, 0xCA,0xC5, 0xCC,0xCC, 0xCE, 0xCA]
    for i, (a, b) in enumerate(zip(tiles_old, tiles_new)):
        off = CLOCK_SPR + 1 + 4 * i + 2
        if rom[off] != a:
            raise SystemExit("clock sprite %d tile unexpected: %02X" % (i, rom[off]))
        rom[off] = b
    say("Clock screen: label string -> %s; sprite tiles retargeted for repeated C/O/D/M" % clock_new.decode("shift_jis"))


    # ---- UI fix: Extra menu sprites + top HUD day/weekday tiles
    def _rle_decompress(src, p0):
        out = bytearray(); p = p0
        while True:
            c = src[p]; p += 1
            if c == 0xFF:
                break
            if c < 0x80:
                n = c + 1
                out += src[p:p+n]; p += n
            else:
                n = (c & 0x7F) + 2
                out += bytes([src[p]]) * n; p += 1
        return bytes(out), p

    def _rle_compress(data):
        out = bytearray(); i = 0; n = len(data)
        while i < n:
            j = i
            while j < n and data[j] == data[i] and j - i < 128:
                j += 1
            run = j - i
            if run >= 3:
                out.append(0x80 | (run - 2)); out.append(data[i]); i = j; continue
            k = i; lit = bytearray()
            while k < n and len(lit) < 128:
                r = 1
                while k + r < n and data[k+r] == data[k] and r < 3:
                    r += 1
                if r >= 3:
                    break
                lit.append(data[k]); k += 1
            if not lit:
                lit.append(data[i]); k = i + 1
            out.append(len(lit) - 1); out += lit; i = k
        out.append(0xFF)
        return bytes(out)

    F3 = {
        'A': ['.#.','#.#','###','#.#','#.#'],
        'D': ['##.','#.#','#.#','#.#','##.'],
        'E': ['###','#..','##.','#..','###'],
        'F': ['###','#..','##.','#..','#..'],
        'G': ['.##','#..','#.#','.#.','##.'],
        'H': ['#.#','#.#','###','#.#','#.#'],
        'I': ['###','.#.','.#.','.#.','###'],
        'L': ['#..','#..','#..','#..','###'],
        'M': ['#.#','###','###','#.#','#.#'],
        'N': ['#.#','##.','#.#','.##','#.#'],
        'O': ['.#.','#.#','#.#','#.#','.#.'],
        'P': ['##.','#.#','##.','#..','#..'],
        'R': ['##.','#.#','##.','#.#','#.#'],
        'S': ['.##','#..','.#.','..#','##.'],
        'T': ['###','.#.','.#.','.#.','.#.'],
        'U': ['#.#','#.#','#.#','#.#','###'],
        'W': ['#.#','#.#','###','###','#.#'],
        'Y': ['#.#','#.#','.#.','.#.','.#.'],
        'a': ['...','##.','..#','#.#','.##'],
        'e': ['...','##.','###','#..','.##'],
        'h': ['#..','#..','##.','#.#','#.#'],
        'o': ['...','##.','#.#','#.#','##.'],
        'r': ['...','##.','#..','#..','#..'],
        'u': ['...','#.#','#.#','#.#','.##'],
        'y': ['...','#.#','#.#','.##','##.'],
        ' ': ['...','...','...','...','...'],
    }

    def _draw_text(text, width, fill, y0=1, gap=1):
        img = [[0]*width for _ in range(8)]
        glyphs = [F3[ch] for ch in text]
        tw = 3*len(glyphs) + gap*(len(glyphs)-1)
        x = max(0, (width - tw)//2)
        for g in glyphs:
            for yy, row in enumerate(g):
                for xx, ch in enumerate(row):
                    if ch == '#':
                        px, py = x+xx, y0+yy
                        if 0 <= px < width and 0 <= py < 8:
                            img[py][px] = fill
            x += 3 + gap
        return img

    def _encode_tiles(img):
        out = bytearray(); width = len(img[0])
        for x0 in range(0, width, 8):
            for y in range(8):
                lo = hi = 0
                for x in range(8):
                    c = img[y][x0+x]
                    lo |= (c & 1) << (7-x)
                    hi |= ((c >> 1) & 1) << (7-x)
                out += bytes([lo, hi])
        return bytes(out)

    def _replace_compressed(start, end, edits):
        data, got_end = _rle_decompress(rom, start)
        if got_end != end:
            raise SystemExit("compressed stream end unexpected at %X: %X" % (start, got_end))
        data = bytearray(data)
        for off, blob in edits:
            data[off:off+len(blob)] = blob
        packed = _rle_compress(bytes(data))
        if len(packed) > end - start:
            raise SystemExit("recompressed stream at %X grew %d > %d" % (start, len(packed), end-start))
        rom[start:start+len(packed)] = packed
        check, _ = _rle_decompress(rom, start)
        if check != bytes(data):
            raise SystemExit("recompressed stream at %X failed round-trip" % start)
        return len(packed), end - start

    # Extra menu: use the game's own 8x8 Clock Set glyphs, not a drawn font.
    # Those glyphs were rendered by the Rev 2 Clock Set loader (label tiles C0-CF)
    # and copied here unchanged, so the outline and yellow fill match SET CLOCK.
    # The original rows are only 5, 4, 7 and 3 sprites wide, too narrow for
    # MINIGAMES (9), FORTUNE (7) and PRINT PLAY (10) at 8 px per letter.
    # The four label metasprites are therefore relocated to free bank 1 space
    # at 01:6743 and widened. Repeated letters reuse one tile.
    CLOCK_GLYPHS = {
        'A': bytes.fromhex('007c3cc276887e807688768876880000'),
        'D': bytes.fromhex('00fc7c8276887688768876887c800000'),
        'E': bytes.fromhex('00fe7e80708e7e807080708e7e800000'),
        'F': bytes.fromhex('00fe7e80708c7c807080708070800000'),
        'G': bytes.fromhex('007c3cc27688708e7e8076883e400000'),
        'I': bytes.fromhex('00fc7c8038403840384038c47c800000'),
        'L': bytes.fromhex('00f07080708070807080708e7e800000'),
        'M': bytes.fromhex('00e6629c76887e806a946a9462840000'),
        'N': bytes.fromhex('00f6728c7a847e807e80768876880000'),
        'O': bytes.fromhex('007c3cc276887688768876883c400000'),
        'P': bytes.fromhex('00fc7c82768876887c80708070800000'),
        'R': bytes.fromhex('00fc7c82768876887c82768876880000'),
        'S': bytes.fromhex('007c3cc0708c3c420ef06e903c400000'),
        'T': bytes.fromhex('00fc7c80384038403840384038400000'),
        'U': bytes.fromhex('00fe768876887688768876883c400000'),
        'Y': bytes.fromhex('00fe7688768876883c401c201c200000'),
    }
    # Tiles 0x91-0xB5 are shared with the Minigames submenu, so the Clock Set
    # glyphs go into sprite tiles 0x1C-0x2B, which stay blank on the Extra menu
    # and on the Minigames submenu.
    # Tiles 0x91-0xB5 stay exactly as in the original Rev 2 so the Minigames
    # submenu keeps its own graphics. The Clock Set glyphs are stored in bank 0
    # and copied every VBlank into sprite tiles 0x5F-0x6E, which are blank and
    # unused while the Extra menu graphics are loaded.
    order = 'ADEFGILMNOPRSTUY'
    glyph_slots = {ch: 0x5F + i for i, ch in enumerate(order)}

    def _extra_meta(text, dx0=0x08, dy=0x10, attr=0x01):
        out = bytearray([0])
        x = dx0
        n = 0
        for ch in text:
            if ch == ' ':
                x += 8
                continue
            out += bytes([dy, x, glyph_slots[ch], attr])
            n += 1
            x += 8
        out[0] = n
        return bytes(out)

    EXTRA_PTR = 0x55F9
    expect_ptrs = bytes.fromhex('09560e562356345651565e567b569456')
    if bytes(rom[EXTRA_PTR:EXTRA_PTR+16]) != expect_ptrs:
        raise SystemExit('extra menu pointer table unexpected: %s' % bytes(rom[EXTRA_PTR:EXTRA_PTR+16]).hex())
    free = 0x6743
    if any(rom[free:free+0x90]):
        raise SystemExit('bank 1 free space for extra metasprites is not empty')
    labels = ['MINIGAMES', 'FORTUNE', 'PRINT PLAY', 'END']
    addr = free
    new_ptrs = []
    for lab in labels:
        blob = _extra_meta(lab)
        rom[addr:addr+len(blob)] = blob
        new_ptrs.append(addr)
        addr += len(blob)
    for i, a in enumerate(new_ptrs):
        rom[EXTRA_PTR + 2 + 2*i] = a & 0xFF
        rom[EXTRA_PTR + 3 + 2*i] = a >> 8
    say('Extra menu: MINIGAMES / FORTUNE / PRINT PLAY / END using Clock Set 8x8 glyphs; metasprites widened at 01:%04X; glyphs loaded to sprite tiles 5F-6E by VBlank routine' % free)


    # VBlank glyph loader for the Extra menu (bank 0 free space 0x3E60).
    vb_call = 0x3E13
    if bytes(rom[vb_call:vb_call+3]) != bytes.fromhex('cdd202'):
        raise SystemExit('vblank wrapper call unexpected')
    STUB = 0x2E00
    LOAD = 0x2E07
    glyphs = b''.join(CLOCK_GLYPHS[ch] for ch in order)
    code = bytearray([0xCD, 0xD2, 0x02, 0xCD, LOAD & 0xFF, LOAD >> 8, 0xC9])
    L = bytearray()
    def emit(*b):
        L.extend(b)
    emit(0xF5, 0xC5, 0xD5, 0xE5)
    emit(0xF0, 0x4F, 0xF5)
    emit(0xAF, 0xE0, 0x4F)
    emit(0x21, 0x20, 0x8B)
    sig_pos = len(L) + 1
    emit(0x11, 0, 0)
    emit(0x06, 0x08)
    loop = LOAD + len(L)
    emit(0x1A, 0xBE)
    jnz = len(L)
    emit(0x20, 0x00)
    emit(0x13, 0x23, 0x05)
    emit(0x20, (loop - (LOAD + len(L) + 2)) & 0xFF)
    emit(0x21)
    glyph_pos = len(L)
    emit(0, 0)
    dest = 0x8000 + 0x5F * 16
    emit(0x11, dest & 0xFF, dest >> 8)
    emit(0x01, 0x00, 0x01)
    cp_loop = LOAD + len(L)
    emit(0x2A, 0x12, 0x13, 0x0B)
    emit(0x78, 0xB1)
    emit(0x20, (cp_loop - (LOAD + len(L) + 2)) & 0xFF)
    done = LOAD + len(L)
    L[jnz + 1] = (done - (LOAD + jnz + 2)) & 0xFF
    emit(0xF1, 0xE0, 0x4F)
    emit(0xE1, 0xD1, 0xC1, 0xF1, 0xC9)
    sig_addr = LOAD + len(L)
    L[sig_pos] = sig_addr & 0xFF
    L[sig_pos + 1] = sig_addr >> 8
    L += bytes(8)
    glyph_addr = LOAD + len(L)
    L[glyph_pos] = glyph_addr & 0xFF
    L[glyph_pos + 1] = glyph_addr >> 8
    L += glyphs
    blob = bytes(code) + bytes(L)
    if any(rom[STUB:STUB + len(blob)]):
        raise SystemExit('loader space not empty: ' + bytes(rom[STUB:STUB+len(blob)]).hex() + ' len ' + str(len(rom)))
    rom[STUB:STUB + len(blob)] = blob
    rom[vb_call:vb_call + 3] = bytes([0xCD, STUB & 0xFF, STUB >> 8])
    b04, _ = _rle_decompress(src, 0x1018A)
    sig = b04[0xB2 * 16:0xB2 * 16 + 8]
    rom[sig_addr:sig_addr + 8] = sig
    say('Extra menu glyph loader at 00:%04X (%d bytes), cursor signature %s' % (STUB, len(blob), sig.hex()))

    # Minigames submenu sprite lists: Rev 0 IPS records at 01:5667, 01:566D and
    # 01:56A8 were applied to Rev 2 and overwrote entries of the submenu lists.
    # Restore the original Rev 2 bytes.
    for a, n in ((0x5667, 2), (0x566D, 2), (0x56A8, 14)):
        rom[a:a + n] = src[a:a + n]
    say('Minigames submenu: restored sprite lists at 01:5667/566D/56A8 from original Rev 2')

    # Fortune birthday cursor: Rev 0 IPS records at 02:63F9 were applied to Rev 2
    # and overwrote the cursor tile list (0B underline) plus the preceding RET.
    # That left a stray "ta" under the birthday and blocked confirming the date.
    FORTUNE_CUR = 0xA3F9
    fortune_src = src[FORTUNE_CUR:FORTUNE_CUR+14]
    if fortune_src != bytes.fromhex('f7c90b0b0b0bc2c2c2c2c2c2c2c2'):
        raise SystemExit('fortune cursor source bytes unexpected')
    rom[FORTUNE_CUR:FORTUNE_CUR+14] = fortune_src
    say('Fortune: restored birthday cursor data at 02:63F9 from original Rev 2')

    # Fortune: translate birthday prompt, date units and result labels.
    # Bank 0x11 graphics stream is not recompressed; recolored Clock Set glyphs
    # are copied into the Fortune BG tiles at runtime by the loader at 00:2F41.
    # The 02:63F9 cursor data stays original; only its destination moves left one column.
    if bytes(rom[0x2E3A:0x2E3D]) != bytes.fromhex('c93838'):
        raise SystemExit("Fortune patch site 0x2E3A unexpected")
    rom[0x2E3A:0x2E3D] = bytes.fromhex('c3412f')
    if bytes(rom[0x2F41:0x30B5]) != bytes.fromhex('000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'):
        raise SystemExit("Fortune patch site 0x2F41 unexpected")
    rom[0x2F41:0x30B5] = bytes.fromhex('f5c5d5e5f04ff5afe04f21109011932f06081abe203413230520f7219b2f2a5f2a577bb228122a4f2a47e5696006102a12130520fae118e62162993ece223ed77721079a3ed3223ec277f1e04fe1d1c1f1c9e3e3ddddb6b6aaaa008dd52f108de52f208df52f308d0530408d1530508d2530608d3530708d4530808d5530908d6530d08c7530e08c8530f08c9530b089a5300000ffffc3c389898181898989898989ffffffff838389898383898989898383ffffffff81818f8f81818f8f8f8f8181ffffffff898989898181898989898989ffffffff8383c7c7c7c7c7c7c7c78383ffffffff8f8f8f8f8f8f8f8f8f8f8181ffffffff8d8d85858181818189898989ffffffffc3c38989898989898989c3c3ffffffff838389898989838389898989ffffffff8383c7c7c7c7c7c7c7c7c7c7ffffffff898989898989c3c3e3e3e3e3ffffffff9d9d89898181959595959d9dffffffff838389898989898989898383ffffffff8989898989898989c3c3e7e7ffff')
    if bytes(rom[0xA068:0xA069]) != bytes.fromhex('04'):
        raise SystemExit("Fortune patch site 0xA068 unexpected")
    rom[0xA068:0xA069] = bytes.fromhex('03')
    if bytes(rom[0xA076:0xA07A]) != bytes.fromhex('63630104'):
        raise SystemExit("Fortune patch site 0xA076 unexpected")
    rom[0xA076:0xA07A] = bytes.fromhex('7a690103')
    if bytes(rom[0xA087:0xA089]) != bytes.fromhex('6363'):
        raise SystemExit("Fortune patch site 0xA087 unexpected")
    rom[0xA087:0xA089] = bytes.fromhex('7a69')
    if bytes(rom[0xA107:0xA108]) != bytes.fromhex('c4'):
        raise SystemExit("Fortune patch site 0xA107 unexpected")
    rom[0xA107:0xA108] = bytes.fromhex('c3')
    if bytes(rom[0xA115:0xA117]) != bytes.fromhex('6363'):
        raise SystemExit("Fortune patch site 0xA115 unexpected")
    rom[0xA115:0xA117] = bytes.fromhex('7a69')
    if bytes(rom[0xA3ED:0xA3EE]) != bytes.fromhex('e4'):
        raise SystemExit("Fortune patch site 0xA3ED unexpected")
    rom[0xA3ED:0xA3EE] = bytes.fromhex('e3')
    if bytes(rom[0xA42A:0xA439]) != bytes.fromhex('d09cd1d29ed3d478d5d6d7d8d9780c'):
        raise SystemExit("Fortune patch site 0xA42A unexpected")
    rom[0xA42A:0xA439] = bytes.fromhex('d2d6d9d2d8c2d1d4d8d9d3cfd0cdc2')
    if bytes(rom[0xA97A:0xA9F1]) != bytes.fromhex('0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'):
        raise SystemExit("Fortune patch site 0xA97A unexpected")
    rom[0xA97A:0xA9F1] = bytes.fromhex('f57df57c216c075f1600193e0acdb811f53e0acdb811f53e0acdb811f57dcdd163f1cdd163f1cdd163f1cdd1633ecdcd3a64033ed8cd3a6403f13c6f26003e0acdb811f57dcdcb63f1cdd1633ececd3a64033ed7cd3a6403f13c6f26003e0acdb811f57dcdcb63f1cdd1633ecfcd3a64033ecfcd3a64c9')
    if bytes(rom[0x71EBF:0x71EC4]) != bytes.fromhex('7778797a7b'):
        raise SystemExit("Fortune patch site 0x71EBF unexpected")
    rom[0x71EBF:0x71EC4] = bytes.fromhex('d5d79bd2c2')
    if bytes(rom[0x71ED8:0x71EDB]) != bytes.fromhex('8e8f90'):
        raise SystemExit("Fortune patch site 0x71ED8 unexpected")
    rom[0x71ED8:0x71EDB] = bytes.fromhex('d6d2cd')
    if bytes(rom[0x71F2D:0x71F32]) != bytes.fromhex('be9b9c9d9e'):
        raise SystemExit("Fortune patch site 0x71F2D unexpected")
    rom[0x71F2D:0x71F32] = bytes.fromhex('d3d2d0d5d9')
    say("Fortune: ENTER BIRTHDAY, YR/MO/DD, LOVE/MONEY/HEALTH via Clock Set glyphs")

    # The Fortune loader is chained from the Extra loader with jp $2F41 at 00:2E3A.
    # That jump overwrote the first bytes of the Extra cursor signature, so the
    # Extra glyphs were never copied. Keep the jump and point the comparison at
    # an intact copy of the signature in free space at 00:30C0.
    if bytes(rom[0x2E3A:0x2E3D]) != bytes.fromhex('c3412f'):
        raise SystemExit('fortune chain jump missing')
    if bytes(rom[0x2E14:0x2E17]) != bytes.fromhex('113b2e'):
        raise SystemExit('extra signature pointer unexpected: ' + bytes(rom[0x2E14:0x2E17]).hex())
    if any(rom[0x30C0:0x30C8]):
        raise SystemExit('signature relocation space not empty')
    rom[0x30C0:0x30C8] = bytes.fromhex('38383c2cfee6ff83')
    rom[0x2E14:0x2E17] = bytes.fromhex('11c030')
    say('Extra menu: cursor signature relocated to 00:30C0 so the Fortune chain does not overwrite it')

    # Minigames submenu names are still Japanese sprites (hasande kuru / narabete pon /
    # hotcake hot). Draw them with the same Clock Set glyphs. The Extra glyph block at
    # 00:2E43 runs into the Fortune loader at 00:2F41, which overwrote the last two bytes
    # of Y (a speck under the Y in PRINT PLAY). Keep an intact copy, plus C H K W, in free
    # space at 00:30D0 and load all 20 tiles into sprite tiles 0x5F-0x72. Tiles 0x6F-0x72
    # are blank on both the Extra menu and the submenu.
    GLYPH_COPY = 0x30D0
    extra_letters = {
        'C': bytes.fromhex('007c3cc27688708e768876883c400000'),
        'H': bytes.fromhex('00fe768876887e807688768876880000'),
        'K': bytes.fromhex('00ee66986c9078847c82768876880000'),
        'W': bytes.fromhex('00e6629c6a946a947e80768862840000'),
    }
    full_glyphs = b''.join(CLOCK_GLYPHS[ch] for ch in order) + b''.join(extra_letters[ch] for ch in 'CHKW')
    assert len(full_glyphs) == 20 * 16
    if any(rom[GLYPH_COPY:GLYPH_COPY + len(full_glyphs)]):
        raise SystemExit('glyph copy space not empty')
    rom[GLYPH_COPY:GLYPH_COPY + len(full_glyphs)] = full_glyphs
    if bytes(rom[0x2E23:0x2E25]) != bytes.fromhex('432e'):
        raise SystemExit('glyph source pointer unexpected')
    rom[0x2E23] = GLYPH_COPY & 0xFF
    rom[0x2E24] = GLYPH_COPY >> 8
    if bytes(rom[0x2E28:0x2E2B]) != bytes.fromhex('010001'):
        raise SystemExit('glyph copy length unexpected')
    rom[0x2E29] = len(full_glyphs) & 0xFF
    rom[0x2E2A] = len(full_glyphs) >> 8
    slots = dict(glyph_slots)
    for i, ch in enumerate('CHKW'):
        slots[ch] = 0x6F + i

    def _sub_meta(text, dx0=0x08, dy=0x10, attr=0x01):
        out = bytearray([0])
        x = dx0
        n = 0
        for ch in text:
            if ch == ' ':
                x += 8
                continue
            out += bytes([dy, x, slots[ch], attr])
            n += 1
            x += 8
        out[0] = n
        return bytes(out)

    sub_free = 0x67C0
    sub_labels = ['SANDWICH', 'LINE UP', 'HOTCAKE']
    addr = sub_free
    sub_ptrs = []
    for lab in sub_labels:
        blob = _sub_meta(lab)
        if any(rom[addr:addr + len(blob)]):
            raise SystemExit('submenu metasprite space not empty')
        rom[addr:addr + len(blob)] = blob
        sub_ptrs.append(addr)
        addr += len(blob)
    for i, a in enumerate(sub_ptrs):
        off = EXTRA_PTR + 10 + 2 * i
        rom[off] = a & 0xFF
        rom[off + 1] = a >> 8
    say('Minigames submenu: SANDWICH / LINE UP / HOTCAKE in Clock Set glyphs; glyphs relocated to 00:30D0 (fixes Y speck) and C H K W loaded to sprite tiles 6F-72')

    # Fortune result: 8E/8F/90 on the row under LOVE are not the money label (they are
    # not visible text). The visible おかね is tiles 91/92/93 beside the coins.
    # Restore 8E-90 and put N/E/Y on 91-93; move the runtime M/O write down to that row.
    if bytes(rom[0x71ED8:0x71EDB]) != bytes.fromhex('d6d2cd'):
        raise SystemExit('money row unexpected')
    rom[0x71ED8:0x71EDB] = bytes.fromhex('8e8f90')
    if bytes(rom[0x71F04:0x71F07]) != bytes.fromhex('919293'):
        raise SystemExit('okane tiles unexpected')
    rom[0x71F04:0x71F07] = bytes.fromhex('d6d2cd')
    if bytes(rom[0x2F79:0x2F7C]) != bytes.fromhex('216299'):
        raise SystemExit('MO write address unexpected ' + bytes(rom[0x2F79:0x2F7C]).hex())
    rom[0x2F79:0x2F7C] = bytes.fromhex('21a299')
    say('Fortune result: MONEY moved onto the おかね row; unused 8E-90 restored')

    # Day-marker tiles 1E/1F are stored as RLE runs inside a stream that is also entered
    # mid-way, so the compressed layout must stay byte-for-byte. Only run values change.
    # 1E runs: 290-292, 292-296, 296-298, 298-29E, 29E-2A0
    # 1F runs/literals: 2A0-2A2, 2A2-2A4, 2A4-2A6, 2A6, 2A7-2AA, 2AA-2AE, 2AE-2B0
    day = bytes.fromhex("78784848484848484848484848487878" + "00006565151555555555737301010303")
    run_slots = {
        0x290: 0x4414A, 0x291: 0x4414A,
        0x292: 0x4414C, 0x293: 0x4414C, 0x294: 0x4414C, 0x295: 0x4414C,
        0x296: 0x4414E, 0x297: 0x4414E,
        0x298: 0x44150, 0x299: 0x44150, 0x29A: 0x44150, 0x29B: 0x44150, 0x29C: 0x44150, 0x29D: 0x44150,
        0x29E: 0x44152, 0x29F: 0x44152,
        0x2A0: 0x44154, 0x2A1: 0x44154,
        0x2A2: 0x44156, 0x2A3: 0x44156,
        0x2A4: 0x44158, 0x2A5: 0x44158,
        0x2A7: 0x4415C, 0x2A8: 0x4415C, 0x2A9: 0x4415C,
        0x2AE: 0x44163, 0x2AF: 0x44163,
    }
    lit_slots = {0x2A6: 0x4415A, 0x2AA: 0x4415E, 0x2AB: 0x4415F, 0x2AC: 0x44160, 0x2AD: 0x44161}
    for i, b in enumerate(day):
        off = 0x290 + i
        if off in run_slots:
            rom[run_slots[off]] = b
        elif off in lit_slots:
            rom[lit_slots[off]] = b
        else:
            raise SystemExit("day tile byte %X unmapped" % off)
    chk, _ = _rle_decompress(rom, 0x43FB0)
    if chk[0x290:0x2B0] != day:
        raise SystemExit("day tile patch did not decode to Day")
    say("HUD: day-marker tiles 1E/1F -> Day (in-place RLE value edits, stream layout unchanged)")

    for text, off in (("Su", 0x5657F), ("Mo", 0x5658F), ("Tu", 0x5659F), ("We", 0x565AF), ("Th", 0x565BF), ("Fr", 0x565CF), ("Sa", 0x565DF)):
        rom[off:off+16] = _encode_tiles(_draw_text(text, 8, fill=3))
    say("HUD weekdays 15:657F -> Su Mo Tu We Th Fr Sa")

    # misc translations
    misc_path = P("script/misc_translations.json")
    cards_written = titles_written = 0
    if os.path.exists(misc_path):
        misc = json.load(open(misc_path, encoding="utf-8"))
        for c in misc.get("clow_cards", []):
            if not c.get("en"):
                continue
            slot = CARD_BASE + 16 * c["index"]
            data = bytes.fromhex(c["encoded_hex"].replace(" ", "")) if c.get("encoded_hex") else center_slot(c["en"])
            if len(data) != 16:
                raise SystemExit("card %d slot data not 16 bytes" % c["index"])
            rom[slot:slot + 16] = data
            cards_written += 1
        for t in misc.get("episode_titles", []):
            if not t.get("en"):
                continue
            s, e = int(t["start"], 16), int(t["end"], 16)
            enc = sjis_fullwidth(t["en"])
            if len(enc) > e - s + 1:
                raise SystemExit("episode title %s too long" % t["index"])
            rom[s:e + 1] = enc + b"\x81\x40" * ((e - s + 1 - len(enc)) // 2)
            titles_written += 1
    say("Misc: %d Clow Card names written, %d episode titles written" % (cards_written, titles_written))

    # story strings
    placed = []
    bank_i, ptr = 0, 0x4000
    skipped_short = untranslated = 0
    entries = []
    for path in sorted(glob.glob(P("script/batches/bank_*.json"))):
        entries += json.load(open(path, encoding="utf-8"))["entries"]
    for e in sorted(entries, key=lambda e: int(e["start"], 16)):
        en = (e.get("en") or "").strip()
        if not en:
            untranslated += 1; continue
        start, end = int(e["start"], 16), int(e["end"], 16)
        span = end - start + 1
        if span < 4:
            skipped_short += 1
            say("WARNING: id %s span %d < 4 bytes; left in Japanese" % (e["id"], span))
            continue
        body = encode_story(e["en"])
        need = len(body) + 3
        if ptr + need > 0x8000:
            bank_i += 1; ptr = 0x4000
        if bank_i >= len(STORY_BANKS):
            raise SystemExit("out of expansion space")
        tb = STORY_BANKS[bank_i]
        base = tb * 0x4000
        if any(b != 0xFF for b in rom[base + ptr - 0x4000: base + ptr - 0x4000 + need]):
            raise SystemExit("expansion target not empty at %02X:%04X" % (tb, ptr))
        sb = start // 0x4000
        ret = 0x4000 + ((end + 1) % 0x4000)
        off = base + ptr - 0x4000
        rom[off:off + len(body)] = body
        rom[off + len(body):off + need] = bytes([0xFB, ret & 0xFF, ret >> 8])
        rom[start:start + 4] = bytes([0xFA, tb, ptr & 0xFF, ptr >> 8])
        for k in range(start + 4, end + 1):
            rom[k] = 0x00
        placed.append(dict(id=e["id"], start=start, end=end, sb=sb, tb=tb, ptr=ptr, ret=ret))
        ptr += need
    say("Story: %d translated strings packed, %d untranslated left Japanese, %d short spans skipped; expansion banks used: %s"
        % (len(placed), untranslated, skipped_short,
           sorted({"%02X" % p["tb"] for p in placed}) or "none"))

    fix_checksums(rom)
    return src, bytes(rom), placed, W, S, b20_new

# ---------------------------------------------------------------- verification
def verify(src, rom, placed, W, S, b20):
    errs = []
    ok = lambda cond, msg: (say("  PASS  " + msg) if cond else (errs.append(msg), say("  FAIL  " + msg)))
    say("Verification:")
    ok(len(rom) == 0x100000, "ROM size 1 MB (%d bytes)" % len(rom))
    ok(rom[0x148] == 0x05, "header ROM size byte 0x0148 = %02X" % rom[0x148])
    ok(rom[0x147] == 0x10 == src[0x147], "cartridge type 0x0147 = %02X (MBC3+TIMER+RAM+BATT) preserved" % rom[0x147])
    h = 0
    for i in range(0x134, 0x14D):
        h = (h - rom[i] - 1) & 0xFF
    ok(h == rom[0x14D], "header checksum 0x014D = %02X (calc %02X)" % (rom[0x14D], h))
    g = (sum(rom) - rom[0x14E] - rom[0x14F]) & 0xFFFF
    ok(g == (rom[0x14E] << 8 | rom[0x14F]), "global checksum = %04X (calc %04X)" % (rom[0x14E] << 8 | rom[0x14F], g))
    ok(hashlib.sha1(src).hexdigest() == SRC_SHA1, "original Rev 2 ROM untouched")
    ok(rom[0x2AD8] == src[0x2AD8] and rom[0x2AE6:0x2AE8] == src[0x2AE6:0x2AE8],
       "Rev 2 0x2AD8 (%s) and 0x2AE6 (%s) unchanged" % (rom[0x2AD8:0x2AD9].hex(), rom[0x2AE6:0x2AE8].hex()))
    vecs = [(0x42, 0x3E00), (0x4A, 0x3E23), (0x52, 0x3E38)]
    ok(all(rom[v:v+3] == bytes([0xC3, t & 255, t >> 8]) for v, t in vecs),
       "interrupt vectors 0x42/0x4A/0x52 jump to wrappers 0x3E00/0x3E23/0x3E38")
    Wexp = bytearray(W)
    # Extra-menu glyph loader is hooked at the VBlank wrapper call 00:3E13.
    if Wexp[0x13:0x16] == bytes.fromhex('cdd202'):
        Wexp[0x13:0x16] = bytes.fromhex('cd002e')
    ok(rom[0x3E00:0x3E00+len(W)] == bytes(Wexp) and rom[0x3FC0:0x3FC0+len(S)] == S, "wrappers and stub present as relocated")
    ok(rom[REV2_TEXT_HOOK:REV2_TEXT_HOOK+5] == bytes.fromhex("c3c03f0000"), "text hook at 0x164A = jp $3FC0")
    bad = leftover_rev0(rom[0x3E00:0x3E57], 0x3E00, "wrappers") + leftover_rev0(rom[0x3FC0:0x3FF8], 0x3FC0, "stub") \
        + leftover_rev0(rom[0x80000:0x80222], 0x4000, "bank20")
    ok(not bad, "no leftover Rev 0 Bank 0 addresses in wrappers/stub/Bank 20%s" % ("" if not bad else ": " + "; ".join(bad)))
    calls = [(c, t) for c, b, t in disasm_spans(rom[0x80000:0x80222], 0x4000) if len(b) == 3 and b[0] in (0xCD, 0xC3) and (b[1] | b[2] << 8) < 0x4000]
    say("        Bank 20 calls into Bank 0: " + ", ".join("%04X %s" % (c, t) for c, t in calls))
    ok(rom[0x88000:0x8C000] == expansion_data()[0x8000:0xC000], "Bank 22 copied intact")
    # trampolines
    good = 0
    for p in placed:
        s, e = p["start"], p["end"]
        t = rom[s:s+4]
        if t[0] != 0xFA: errs.append("id %s trampoline missing" % p["id"]); continue
        tb, a = t[1], t[2] | t[3] << 8
        if tb not in STORY_BANKS or not 0x4000 <= a < 0x8000:
            errs.append("id %s bad trampoline target" % p["id"]); continue
        i = tb * 0x4000 + a - 0x4000
        steps = 0
        while not (rom[i] == 0xC2 and rom[i+1] == 0xFB):
            i += 1; steps += 1
            if steps > 4000 or i % 0x4000 == 0x3FFF:
                break
        ret = rom[i+2] | rom[i+3] << 8
        exp_ret = 0x4000 + ((e + 1) % 0x4000)
        if not (rom[i] == 0xC2 and rom[i+1] == 0xFB and ret == exp_ret and (tb, a) == (p["tb"], p["ptr"])):
            errs.append("id %s trampoline does not round-trip" % p["id"]); continue
        if any(rom[k] != 0 for k in range(s + 4, e + 1)):
            errs.append("id %s span padding not 00" % p["id"]); continue
        good += 1
    ok(good == len(placed), "trampolines valid and round-trip to Rev 2 span end+1: %d/%d" % (good, len(placed)))
    # untranslated spans untouched
    touched = set()
    for p in placed:
        touched.update(range(p["start"], p["end"] + 1))
    stray = []
    entries = []
    for path in sorted(glob.glob(P("script/batches/bank_*.json"))):
        entries += json.load(open(path, encoding="utf-8"))["entries"]
    for e in entries:
        s, en_ = int(e["start"], 16), int(e["end"], 16)
        if s in touched: continue
        if rom[s:en_+1] != src[s:en_+1]:
            stray.append(e["id"])
    ok(not stray, "untranslated story spans unchanged (%d checked)%s" % (len(entries) - len(placed), "" if not stray else ": " + str(stray[:5])))
    # clow cards
    mp = P("script/misc_translations.json")
    if os.path.exists(mp):
        cards = json.load(open(mp, encoding="utf-8")).get("clow_cards", [])
        cok = 0
        for c in cards:
            slot = CARD_BASE + 16 * c["index"]
            data = rom[slot:slot+16]
            if c.get("en"):
                txt = data.replace(b"\x81\x40", b"").decode("shift_jis").translate({0xFF01+i: 0x21+i for i in range(94)})
                cok += txt == c["en"]
            else:
                cok += data == src[slot:slot+16]
        ok(cok == CARD_SLOTS and len(cards) == CARD_SLOTS, "Clow Card slots 0xCE19-0xCFC8 hold expected names: %d/%d" % (cok, CARD_SLOTS))
    return errs

def _print_rle_decompress(src, p):
    out=bytearray()
    while True:
        c=src[p]; p+=1
        if c==0xFF:
            break
        if c<0x80:
            n=c+1
            out+=src[p:p+n]; p+=n
        else:
            n=(c&0x7F)+2
            out+=bytes([src[p]])*n; p+=1
    return bytes(out), p

def _print_rle_compress(data):
    out=bytearray(); i=0; n=len(data)
    while i<n:
        j=i
        while j<n and data[j]==data[i] and j-i<128:
            j+=1
        run=j-i
        if run>=3:
            out.append(0x80 | (run-2)); out.append(data[i]); i=j; continue
        k=i; lit=bytearray()
        while k<n and len(lit)<128:
            r=1
            while k+r<n and data[k+r]==data[k] and r<3:
                r+=1
            if r>=3:
                break
            lit.append(data[k]); k+=1
        if not lit:
            lit.append(data[i]); k=i+1
        out.append(len(lit)-1); out+=lit; i=k
    out.append(0xFF)
    return bytes(out)

def _print_rle_compress_optimal(data):
    data=bytes(data)
    n=len(data)
    cost=[0]*(n+1)
    choice=[None]*n
    for i in range(n-1,-1,-1):
        best=10**9
        run=1
        while run<129 and i+run<n and data[i+run]==data[i]:
            run+=1
        for k in range(2,run+1):
            c=2+cost[i+k]
            if c<best:
                best=c;choice[i]=(1,k)
        for k in range(1,min(128,n-i)+1):
            c=1+k+cost[i+k]
            if c<best:
                best=c;choice[i]=(0,k)
        cost[i]=best
    out=bytearray();i=0
    while i<n:
        typ,k=choice[i]
        if typ:
            out += bytes([0x80+k-2,data[i]])
        else:
            out.append(k-1);out += data[i:i+k]
        i+=k
    out.append(255)
    return bytes(out)

def main():
    src, rom, placed, W, S, b20 = build()
    rom = bytearray(rom)
    # Print Play relief prompt: レリーフをえらんでください -> SELECT RELIEF
    # Uses the Print Play screen's own 8x8 font (A=0x15 ... Z=0x2E, blank=0x00).
    prompt = bytes.fromhex('e0e1e2e3d187c8d2a68e9f9483')
    if bytes(rom[0x8A35:0x8A42]) != prompt:
        raise SystemExit('print play relief prompt unexpected')
    rom[0x8A35:0x8A42] = bytes.fromhex('2c1314133c1e001213140d1315')  # SELECT RELIEF from tab letters
    say('Print Play: relief prompt -> SELECT RELIEF')

    # Print Play tabs, four 8x8 tiles each, redrawn with that same font.
    # Font background 0 is recolored to the tab background (1 or 2).
    font_base = 0x5562F

    def _glyph(ch):
        tid = 0x15 + (ord(ch) - ord('A'))
        return bytes(rom[font_base + tid * 16:font_base + tid * 16 + 16])

    def _recolor(tile, bg):
        out = bytearray()
        for y in range(8):
            lo, hi = tile[y * 2], tile[y * 2 + 1]
            nlo = nhi = 0
            for x in range(8):
                c = ((lo >> (7 - x)) & 1) | (((hi >> (7 - x)) & 1) << 1)
                if c == 0:
                    c = bg
                bit = 7 - x
                nlo |= (c & 1) << bit
                nhi |= ((c >> 1) & 1) << bit
            out += bytes((nlo, nhi))
        return bytes(out)

    def _write_tab(text, bg, offs, split=None):
        for i, ch in enumerate(text):
            data = _recolor(_glyph(ch), bg)
            off = offs[i]
            if split == i:
                if rom[off + 2] != 0x7F:
                    raise SystemExit('tile 0x13 marker missing')
                rom[off:off + 2] = data[:2]
                rom[off + 3:off + 17] = data[2:]
            else:
                rom[off:off + 16] = data

    if bytes(rom[0xF904:0xF906]) != bytes.fromhex('ff00'):
        raise SystemExit('print tab tiles unexpected')
    _write_tab('HIRA', 1, [0xF904, 0xF914, 0xF924, 0xF934])
    _write_tab('KATA', 2, [0xFA06, 0xFA16, 0xFA26, 0xFA36])
    _write_tab('SYMB', 1, [0xFAFE, 0xFB0E, 0xFB1E, 0xFB2E])
    _write_tab('CHAR', 2, [0xFBF6, 0xFC06, 0xFC16, 0xFC26])
    _write_tab('RELF', 1, [0xF964, 0xF974, 0xF985, 0xF995], split=1)
    say('Print Play: tabs -> HIRA / KATA / SYMB / CHAR / RELF in the Print Play font')
    # Approved Print Play button: プリント -> PRINT (mockup A3).
    # 5x3-tile button at columns 15-19, rows 0-2; preserve its border.
    print_button_rows = [
        '#####..######..##.##...##....###',
        '######.#######.##.###..##.######',
        '##..##.##...##.##.###..##.######',
        '##..##.##...##.##.####.##...##..',
        '##..##.#######.##.##.####...##..',
        '######.######..##.##.####...##..',
        '#####..##..##..##.##..###...##..',
        '##.....##..##..##.##...##...##..',
        '##.....##...##.##.##...##...##..',
        '##.....##...##.##.##...##...##..',
    ]
    print_start, print_end = 0xF857, 0xFD7E
    print_data, print_got_end = _print_rle_decompress(rom, print_start)
    if print_got_end != print_end:
        raise SystemExit('Print Play graphics stream unexpected')
    print_data = bytearray(print_data)
    print_tiles = [[0x07, 0x08, 0x09, 0x0A, 0x0B],
                   [0x17, 0x18, 0x19, 0x1A, 0x1B],
                   [0x27, 0x28, 0x29, 0x2A, 0x2B]]
    for y in range(7, 17):
        for x in range(3, 37):
            t = print_tiles[y // 8][x // 8]
            off = t * 16 + (y % 8) * 2
            bit = 7 - x % 8
            color = ((print_data[off] >> bit) & 1) | (((print_data[off + 1] >> bit) & 1) << 1)
            if color not in (0, 2):
                raise SystemExit('Print Play button interior unexpected')
            white = 4 <= x < 36 and print_button_rows[y - 7][x - 4] == '#'
            print_data[off] &= ~(1 << bit) & 0xFF
            if white:
                print_data[off + 1] &= ~(1 << bit) & 0xFF
            else:
                print_data[off + 1] |= 1 << bit
    print_packed = _print_rle_compress(bytes(print_data))
    if len(print_packed) > print_end - print_start:
        raise SystemExit('Print Play button graphics exceed available space')
    rom[print_start:print_end] = print_packed + b'\xFF' * (print_end - print_start - len(print_packed))
    if _print_rle_decompress(rom, print_start)[0] != bytes(print_data):
        raise SystemExit('Print Play button graphics failed round-trip')
    say('Print Play: button -> PRINT (approved A3); compressed %d / %d bytes' %
        (len(print_packed), print_end - print_start))

    # Print Play follow-up: restrict Extra glyphs to the Extra menu and submenu.
    # The old signature at 8B20 also occurs on Print Play, where it overwrote
    # the selected printer button's sprite tiles.
    if bytes(rom[0x2E11:0x2E17]) != bytes.fromhex('21208b11c030'):
        raise SystemExit('Extra menu loader signature check unexpected')
    extra_sig = bytes.fromhex('fffefff9ffe6ff98')
    rom[0x2E11:0x2E14] = bytes.fromhex('211890')
    rom[0x30C0:0x30C8] = extra_sig
    say('Extra menu glyph loader: restricted to Extra menu and Minigames submenu (signature 9018)')

    # Selected printer button is a separate sprite overlay: dark letters on pink.
    sel_start, sel_end = 0x7A194, 0x7A29E
    sel_data, sel_got = _print_rle_decompress(rom, sel_start)
    if sel_got != sel_end or len(sel_data) != 336:
        raise SystemExit('selected Print Play button stream unexpected')
    sel_data = bytearray(sel_data)
    for y in range(7, 17):
        for x in range(3, 36):
            off = 16 + ((y // 8) * 5 + x // 8) * 16 + (y % 8) * 2
            bit = 7 - x % 8
            color = ((sel_data[off] >> bit) & 1) | (((sel_data[off + 1] >> bit) & 1) << 1)
            if color not in (2, 3):
                raise SystemExit('selected Print Play button interior unexpected')
            letter = 4 <= x < 36 and print_button_rows[y - 7][x - 4] == '#'
            if letter:
                sel_data[off] |= 1 << bit
            else:
                sel_data[off] &= ~(1 << bit) & 0xFF
            sel_data[off + 1] |= 1 << bit
    sel_packed = _print_rle_compress_optimal(bytes(sel_data))
    if len(sel_packed) > sel_end - sel_start:
        raise SystemExit('selected Print Play button exceeds available space')
    rom[sel_start:sel_end] = sel_packed + bytes([255]) * (sel_end - sel_start - len(sel_packed))
    if _print_rle_decompress(rom, sel_start)[0] != bytes(sel_data):
        raise SystemExit('selected Print Play button round-trip failed')
    say('Print Play: selected button -> PRINT; compressed %d / %d bytes' %
        (len(sel_packed), sel_end - sel_start))

    # Printer dialogs: load the existing Print Play Latin font into VRAM bank 1.
    # Encoded letters 60-79 are otherwise unused by this table-driven renderer.
    class _Asm:
        def __init__(self, base):
            self.base=base; self.out=bytearray(); self.labels={}; self.fix=[]
        def e(self, *bs):
            for b in bs:
                if isinstance(b,str): self.out += bytes.fromhex(b)
                else: self.out.append(b)
        def w(self, op, val):
            self.e(op,val&255,val>>8)
        def label(self,n):
            self.labels[n]=self.base+len(self.out)
        def jr(self,op,n):
            self.e(op,0); self.fix.append((len(self.out)-1,n,'jr'))
        def addr(self,op,n,add=0):
            self.e(op,0,0); self.fix.append((len(self.out)-2,n,add))
        def finish(self):
            for pos,n,k in self.fix:
                dest=self.labels[n]
                if k=='jr':
                    delta=dest-(self.base+pos+1)
                    if not -128<=delta<=127: raise SystemExit('branch too far: '+n)
                    self.out[pos]=delta&255
                else:
                    dest+=k
                    self.out[pos]=dest&255;self.out[pos+1]=dest>>8
            return bytes(self.out)

    asm=_Asm(0x3220)
    # Entered from 02:486E instead of call 0D80.
    # Preserve BC because the renderer uses it as the newline origin.
    asm.e('fe 60'); asm.jr(0x38,'normal')
    asm.e('fe 7a'); asm.jr(0x30,'normal')
    asm.e('d6 60 c6 80')        # A = 80 + letter index
    asm.addr(0xcd,'load')

    asm.w(0xcd,0x0d80)          # safe write tile
    asm.e('3e 08')
    asm.jr(0x18,'attr')

    asm.label('normal')
    asm.w(0xcd,0x0d80)
    asm.e('3e 00')

    asm.label('attr')
    asm.e('f5 d5 c5')
    asm.e('4f')                 # C = bank flag
    asm.e('f0 4f f5')
    asm.e('f3 3e 01 e0 4f')
    asm.addr(0xcd,'wait')
    asm.e('7e e6 f7 b1 4f')
    asm.addr(0xcd,'wait')
    asm.e('71')
    asm.e('f1 e0 4f fb')
    asm.e('c1 d1 f1 c9')

    asm.label('wait')
    asm.e('f0 40 cb 7f c8')     # LCD off -> accessible
    asm.label('waitloop')
    asm.e('f0 41 e6 02')
    asm.jr(0x20,'waitloop')
    asm.e('c9')

    asm.label('load')
    asm.e('f5 c5 d5 e5')
    asm.e('f0 4f f5')
    asm.e('f3 3e 01 e0 4f')

    asm.w(0x11,0x8800+25*16)
    asm.addr(0x21,'font',25*8)
    asm.e('06 08')
    asm.label('check')
    asm.addr(0xcd,'wait')
    asm.e('1a be')
    asm.jr(0x20,'checkdone_mismatch')
    asm.e('23 13 13 05')
    asm.jr(0x20,'check')
    asm.addr(0xc3,'loaded')

    asm.label('checkdone_mismatch')
    asm.addr(0x21,'font')
    asm.w(0x11,0x8800)
    asm.e('06 d0')              # 26 * 8 rows
    asm.label('copyloop')
    asm.addr(0xcd,'wait')
    asm.e('7e 12')
    asm.e('13')
    asm.addr(0xcd,'wait')
    asm.e('2a 12 13')
    asm.e('05')
    asm.jr(0x20,'copyloop')

    # Keep bank-1 tile 0 blank if a dismissed dialog leaves its attributes.
    asm.w(0x21,0x9000)
    asm.e('06 10')
    asm.label('clear')
    asm.addr(0xcd,'wait')
    asm.e('af 22 05')
    asm.jr(0x20,'clear')

    asm.label('loaded')
    asm.e('f1 e0 4f fb')
    asm.e('e1 d1 c1 f1 c9')

    asm.label('font')
    font=bytearray()
    for i in range(26):
        off=0x5562f+(0x15+i)*16
        for y in range(8):
            font.append(rom[off+y*2] | rom[off+y*2+1])
    for b in font: asm.e(b)
    hook=asm.finish()
    if any(rom[0x3220:0x3220+len(hook)]) or 0x3220+len(hook)>0x3e00:
        raise SystemExit('Print Play dialog hook space unavailable')
    if bytes(rom[0x886e:0x8871]) != bytes.fromhex('cd800d'):
        raise SystemExit('Print Play text renderer unexpected')
    rom[0x3220:0x3220+len(hook)]=hook
    rom[0x886e:0x8871]=bytes.fromhex('cd2032')


    def _dialog(lines):
        out=bytearray()
        for row,col,text in lines:
            if isinstance(text,tuple):
                text,suffix=text
            else:
                suffix=b''
            length=len(text)+len(suffix)
            if col is None:
                col=(20-length)//2
            if col<1 or col+length>19 or not 6<=row<=16:
                raise SystemExit('Print Play dialog text exceeds frame: '+text)
            addr=0x9800+row*32+col
            out += bytes([0xfd,addr&255,addr>>8])
            for ch in text:
                if 'A'<=ch<='Z': out.append(0x60+ord(ch)-65)
                elif ch==' ': out.append(0x00)
                elif ch=='?': out.append(0xda)
                elif ch=='!': out.append(0xdb)
                elif ch=='.': out.append(0xd4)
                else: raise SystemExit('unsupported dialog character')
            out += suffix
        out.append(0xff)
        return bytes(out)

    dialog_messages=[
      (0x8a5b,_dialog([(7,None,'PRINT?'),(11,6,'PRINT'),(13,6,'CANCEL')])),
      (0x8a7e,_dialog([(10,None,'PRINTING!')])),
    ]
    for i,start in enumerate([0x8a8d,0x8ac2,0x8af7,0x8b2c]):
        dialog_messages.append((start,_dialog([
            (8,None,'PRINTER ERROR!'),
            (10,None,('ERROR ',bytes([0xeb,0xec+i]))),
            (12,None,'SEE THE GAME BOY'),
            (13,None,'PRINTER MANUAL.'),
        ])))
    dialog_messages.append((0x8b61,_dialog([
        (8,None,'PRINTER ERROR!'),
        (10,None,'CONNECT PRINTER.'),
        (12,None,'SEE THE GAME BOY'),
        (13,None,'PRINTER MANUAL.'),
    ])))

    if bytes(rom[0x8a5b:0x8a67]) != bytes.fromhex('fde598e0e1e2e396bd988ada'):
        raise SystemExit('Print Play confirmation text unexpected')
    packed_messages=bytearray()
    relocated={}
    msg_base=0xb200  # unused zero-filled space at the end of bank 2
    for start,msg in dialog_messages:
        relocated[start-0x4000]=msg_base-0x4000+len(packed_messages)
        packed_messages += msg
    capacity=0xc000-msg_base
    if len(packed_messages)>capacity or any(rom[msg_base:msg_base+len(packed_messages)]):
        raise SystemExit('Print Play relocated message space unavailable')
    for p in range(0x8895,0x88a5,2):
        oldptr=rom[p]|rom[p+1]<<8
        if oldptr not in relocated:
            raise SystemExit('Print Play message pointer unexpected')
        newptr=relocated[oldptr]
        rom[p]=newptr&255;rom[p+1]=newptr>>8
    rom[msg_base:msg_base+len(packed_messages)]=packed_messages
    say('Print Play: translated confirmation, printing and printer error messages (%d bytes; capacity %d at 0xB200)' %
        (len(packed_messages),capacity))

    os.makedirs(P("output"), exist_ok=True)
    fix_checksums(rom)
    rom = bytes(rom)
    errs = verify(src, rom, placed, W, S, b20)
    open(P("output/ccs_rev2_en.gbc"), "wb").write(rom)
    ips = make_ips(src, rom)
    bps = make_bps(src, rom)
    open(P("output/ccs_rev2_en.ips"), "wb").write(ips)
    open(P("output/ccs_rev2_en.bps"), "wb").write(bps)
    say("Patch round-trips:")
    for name, fn, data in (("IPS", apply_ips, ips), ("BPS", apply_bps, bps)):
        good = fn(src, data) == rom
        say("  %s  %s applies to Rev 2 -> built ROM (%d bytes)" % ("PASS" if good else "FAIL", name, len(data)))
        if not good: errs.append(name + " round-trip")
    for f in ("output/ccs_rev2_en.gbc", "output/ccs_rev2_en.ips", "output/ccs_rev2_en.bps"):
        b = open(P(f), "rb").read()
        say("  %s  %d bytes  sha1 %s  crc32 %08X" % (f, len(b), hashlib.sha1(b).hexdigest(), zlib.crc32(b)))
    say("BUILD %s (%d failures)" % ("OK" if not errs else "FAILED", len(errs)))
    open(P("output/build_report.txt"), "w", encoding="utf-8").write("\n".join(log) + "\n")
    return 1 if errs else 0

if __name__ == "__main__":
    sys.exit(main())
