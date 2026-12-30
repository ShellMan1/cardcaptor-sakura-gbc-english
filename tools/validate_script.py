#!/usr/bin/env python3
"""Validate translated Cardcaptor Sakura GBC Rev 2 script entries.

Checks (story batches script/batches/bank_XX.json and script/misc_translations.json):
  * every dialogue line fits the VWF box: sum(width[ch] + 1) <= 128 px
  * lines per dialogue box, honouring [BR] and page-break markers ([PAGE]/{C3}/{C6}).
    The Rev 2 C2 newline handler (00:1693 cp $04; call $1A8D) waits for a button and
    clears the box when the 5th line starts, so >4 lines is reported as a WARNING
    (auto-paged), not an error. Japanese units themselves have up to 7 [BR].
  * only printable ASCII 0x20-0x7E plus known markup/control codes
  * no leftover raw/corrupt byte markers such as {93}{ or {97}{DC}
  * story units shorter than 4 bytes are flagged (a 4-byte FA trampoline would
    overwrite past the unit); the builder skips them.
  * spans do not overlap and match the Rev 2 ROM extraction
  * Bank 03 Clow Card names fit their exact 16-byte slots (0xCE19-0xCFC8, 27 cards)

Exit status 1 if any ERROR is found.
"""
import json, os, re, sys, glob

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOX_PX = 128
MAX_LINES = 4
CARD_BASE, CARD_SLOTS, CARD_SLOT = 0xCE19, 27, 16
CARD_END = CARD_BASE + CARD_SLOTS * CARD_SLOT - 1  # 0xCFC8

# Markup -> control byte. [BR] is the C2 newline. Page-break markers are accepted in
# validation but rejected by the builder until their encoding is confirmed.
LINE_BREAKS = {"[BR]"}
PAGE_BREAKS = {"[PAGE]", "{C3}", "{C6}"}
MARKUP_RE = re.compile(r"\[[A-Z_]+\]|\{[0-9A-Fa-f]{2}\}")
RAW_MARKER_RE = re.compile(r"\{[0-9A-Fa-f]{2}\}|\{\||\}\{|\{\{|\}\}")

FW = {0xFF01 + i: 0x21 + i for i in range(94)}  # fullwidth ASCII -> ASCII
WIDTHS = json.load(open(os.path.join(ROOT, "tables/vwf_widths.json"), encoding="utf-8"))["widths"]


def line_px(line):
    return sum(WIDTHS.get(ch, 5) + 1 for ch in line)


def split_tokens(en):
    """Yield ('text', s) / ('br',) / ('page',) / ('bad', s)."""
    pos = 0
    for m in MARKUP_RE.finditer(en):
        if m.start() > pos:
            yield ("text", en[pos:m.start()])
        tok = m.group(0)
        if tok in LINE_BREAKS:
            yield ("br",)
        elif tok in PAGE_BREAKS:
            yield ("page",)
        else:
            yield ("bad", tok)
        pos = m.end()
    if pos < len(en):
        yield ("text", en[pos:])


def check_english(en, label, errors, warnings, check_box=True):
    raw = RAW_MARKER_RE.findall(en)
    if raw:
        errors.append("%s: leftover raw/corrupt byte marker(s): %s" % (label, " ".join(raw)))
    lines = [""]
    pages = [[]]
    for t in split_tokens(en):
        if t[0] == "text":
            for ch in t[1]:
                o = ord(ch)
                if not (0x20 <= o <= 0x7E):
                    errors.append("%s: non-printable/non-ASCII character %r (U+%04X)" % (label, ch, o))
                elif ch in "[]{}" and check_box:
                    warnings.append("%s: literal %r (unrecognised markup?)" % (label, ch))
            lines[-1] += t[1]
        elif t[0] == "br":
            lines.append("")
        elif t[0] == "page":
            pages[-1].append(lines); lines = [""]; pages.append([])
        else:
            errors.append("%s: unknown control/markup token %s" % (label, t[1]))
    pages[-1].append(lines)
    stats = {"max_line_px": 0, "max_lines_per_page": 0}
    if not check_box:
        return stats
    for page in pages:
        plines = [l for l in page]
        # a trailing [BR] closes the unit; it does not start an extra visible line
        flat = []
        for l in plines:
            flat.extend(l)
        if flat and flat[-1] == "":
            flat = flat[:-1]
        stats["max_lines_per_page"] = max(stats["max_lines_per_page"], len(flat))
        if len(flat) > MAX_LINES:
            warnings.append("%s: %d lines in one box (> %d); engine auto-pages after line 4"
                            % (label, len(flat), MAX_LINES))
        for l in flat:
            px = line_px(l)
            stats["max_line_px"] = max(stats["max_line_px"], px)
            if px > BOX_PX:
                errors.append("%s: line %r is %d px (> %d px)" % (label, l, px, BOX_PX))
    return stats


def sjis_fullwidth(s):
    out = bytearray()
    for ch in s:
        if ch == " ":
            out += b"\x81\x40"
        elif "0" <= ch <= "9":
            out += bytes([0x82, 0x4F + ord(ch) - 0x30])
        elif "A" <= ch <= "Z":
            out += bytes([0x82, 0x60 + ord(ch) - 0x41])
        elif "a" <= ch <= "z":
            out += bytes([0x82, 0x81 + ord(ch) - 0x61])
        else:
            raise ValueError(ch)
    return bytes(out)


def main():
    errors, warnings, info = [], [], []
    rom = open(os.path.join(ROOT, "rom/ccs_rev2.gbc"), "rb").read()
    total = translated = 0
    short_units = []
    spans = []
    status_count = {}
    for path in sorted(glob.glob(os.path.join(ROOT, "script/batches/bank_*.json"))):
        doc = json.load(open(path, encoding="utf-8"))
        for e in doc["entries"]:
            total += 1
            label = "%s id %s @%s" % (os.path.basename(path), e["id"], e["start"])
            start, end = int(e["start"], 16), int(e["end"], 16)
            blen = end - start + 1
            if blen != e["byte_length"]:
                errors.append("%s: byte_length %s != end-start+1 %d" % (label, e["byte_length"], blen))
            if start // 0x4000 != int(e["bank"], 16) or end // 0x4000 != start // 0x4000:
                errors.append("%s: span crosses a bank or bank mismatch" % label)
            if rom[end] != 0xC2:
                errors.append("%s: Rev 2 byte at end is %02X, expected C2" % (label, rom[end]))
            spans.append((start, end, label))
            if blen < 4:
                short_units.append(label)
            status_count[e.get("status", "")] = status_count.get(e.get("status", ""), 0) + 1
            en = e.get("en") or ""
            if en.strip():
                translated += 1
                check_english(en, label, errors, warnings)
                if blen < 4:
                    warnings.append("%s: translated but span is %d bytes (<4); builder leaves it Japanese"
                                    % (label, blen))
    spans.sort()
    for a, b in zip(spans, spans[1:]):
        if b[0] <= a[1]:
            errors.append("overlapping spans: %s and %s" % (a[2], b[2]))
    if short_units:
        warnings.append("story units shorter than 4 bytes (builder must not write a trampoline): "
                        + ", ".join(short_units))
    else:
        info.append("story units shorter than 4 bytes: 0 (smallest span is safe for a 4-byte trampoline)")

    # Clow Card names
    misc_path = os.path.join(ROOT, "script/misc_translations.json")
    cards_ok = 0
    if os.path.exists(misc_path):
        misc = json.load(open(misc_path, encoding="utf-8"))
        cards = misc.get("clow_cards", [])
        if len(cards) != CARD_SLOTS:
            errors.append("clow_cards: expected %d entries, found %d" % (CARD_SLOTS, len(cards)))
        for c in cards:
            idx = c["index"]
            slot = CARD_BASE + idx * CARD_SLOT
            label = "clow card %d (%s)" % (idx, c.get("en"))
            if int(c["slot_start"], 16) != slot or int(c["slot_end"], 16) != slot + 15:
                errors.append("%s: slot offsets do not match 0x%06X+16*index" % (label, CARD_BASE))
            if "jp" in c:
                jp = rom[slot:slot + 16].decode("shift_jis", "replace").replace("\u3000", "").strip()
                if jp != c.get("jp"):
                    errors.append("%s: ROM slot holds %r" % (label, jp))
            en = c.get("en") or ""
            if not en:
                continue
            try:
                enc = sjis_fullwidth(en)
            except ValueError as ex:
                errors.append("%s: character %s cannot be encoded as Shift-JIS fullwidth" % (label, ex))
                continue
            if len(enc) > CARD_SLOT:
                errors.append("%s: %r needs %d bytes (> 16-byte slot)" % (label, en, len(enc)))
            else:
                cards_ok += 1
            if c.get("encoded_hex"):
                b = bytes.fromhex(c["encoded_hex"].replace(" ", ""))
                if len(b) != CARD_SLOT or b.replace(b"\x81\x40", b"").decode("shift_jis").translate(FW) != en:
                    errors.append("%s: encoded_hex is not a 16-byte slot holding %r" % (label, en))
        for t in misc.get("episode_titles", []):
            en = t.get("en") or ""
            if en:
                try:
                    enc = sjis_fullwidth(en)
                except ValueError as ex:
                    errors.append("episode title %s: bad character %s" % (t["index"], ex)); continue
                if len(enc) > t["byte_length"]:
                    errors.append("episode title %s: %r needs %d bytes (> %d)"
                                  % (t["index"], en, len(enc), t["byte_length"]))
    if not (CARD_END == 0xCFC8):
        errors.append("card slot math error")

    print("Story entries: %d, translated: %d, status: %s" % (total, translated, status_count))
    print("Clow Card names fitting 16-byte slots: %d/%d" % (cards_ok, CARD_SLOTS))
    for s in info:
        print("INFO:", s)
    for s in warnings:
        print("WARNING:", s)
    for s in errors:
        print("ERROR:", s)
    print("RESULT: %s (%d errors, %d warnings)" % ("FAIL" if errors else "PASS", len(errors), len(warnings)))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
