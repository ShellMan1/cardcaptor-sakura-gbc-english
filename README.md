# Cardcaptor Sakura GBC Rev 2 — English Translation

An unofficial English fan translation patch for **Cardcaptor Sakura: Itsumo Sakura-chan to Issho** (カードキャプターさくら いつもさくらちゃんと一緒), the 1999 Game Boy Color game by MTO and Kodansha. This patch is for **Revision 2** (DMG-AM7J-2).

This repository contains patches and the files needed to rebuild them. **No ROM is included.** Use your own copy of the original game.

The English dialogue uses a variable-width font. The patch expands the ROM from 512 KB to 1 MB and keeps the original cartridge type (MBC3 + real-time clock + battery). Use an emulator or flash cartridge that supports a 1 MB Game Boy Color ROM and the real-time clock.

## Required source ROM

No-Intro name:

**Cardcaptor Sakura - Itsumo Sakura-chan to Issho (Japan) (Rev 2) (GB Compatible).gbc**

| | Original ROM |
|---|---|
| Size | 524,288 bytes (512 KiB) |
| CRC32 | `7243E258` |
| MD5 | `60f6fbdd07d01ad1835269fdeaebb83d` |
| SHA-1 | `a53e7f8d95375aea144e870977b0966cc1fd4b94` |

Other revisions will not work. Extract the ROM first if it is inside a ZIP or 7z archive.

## Result

Either `patch/ccs_rev2_en.bps` or `patch/ccs_rev2_en.ips` produces the same translated ROM:

| | Translated ROM |
|---|---|
| Size | 1,048,576 bytes (1 MiB) |
| CRC32 | `503316C9` |
| MD5 | `aa4e7253d6e52bd7e8daeaa7e9adc33b` |
| SHA-1 | `ff551fc06b466c42978095dd91ced9453ca9b333` |

Patch checksums:

| Patch | Size | CRC32 | SHA-1 |
|---|---:|---|---|
| `patch/ccs_rev2_en.bps` | 640,342 bytes | `2144DF1C` | `8d9475d34943e018209bbf4e61862536aee24a77` |
| `patch/ccs_rev2_en.ips` | 320,593 bytes | `4B64EC6F` | `7529a479f83150bb067c28369dab40dc00d4ce94` |

To check a file on Windows PowerShell, run `Get-FileHash -Algorithm SHA1 "file.gbc"`. On Linux or macOS, run `sha1sum file.gbc` or `shasum file.gbc`.

## How to apply

Apply **one** patch directly to the original Rev 2 ROM. BPS is recommended because it checks the source ROM and the result. Keep the original ROM as a backup.

### Floating IPS (Flips)

1. Open [Floating IPS](https://github.com/Alcaro/Flips) and choose **Apply Patch**.
2. Select `ccs_rev2_en.bps` (or `ccs_rev2_en.ips`).
3. Select your original Rev 2 ROM.
4. Save the patched ROM under a new name.

Command line:

```
flips --apply patch/ccs_rev2_en.bps original.gbc "Cardcaptor Sakura (Rev 2) (EN).gbc"
```

### Beat

Beat by byuu supports BPS patches.

1. Open the graphical version of Beat and choose **Apply Patch**.
2. Select `ccs_rev2_en.bps`, then select your original Rev 2 ROM.
3. Save the patched ROM under a new name.

### RomPatcher.js

1. Open [RomPatcher.js](https://www.marcrobledo.com/RomPatcher.js/).
2. Select your original Rev 2 ROM as the ROM file.
3. Select `ccs_rev2_en.bps` or `ccs_rev2_en.ips` as the patch file.
4. Apply the patch and download the resulting ROM.

### Included Python tool

Python 3.9 or later, with no extra packages:

```
python3 tools/apply_patch.py original.gbc "Cardcaptor Sakura (Rev 2) (EN).gbc"
python3 tools/apply_patch.py original.gbc --verify
```

Add `--format ips` to apply the IPS patch instead. On Windows, use `py` or `python` in place of `python3`.

## What's translated

- Story dialogue: all 2,809 extracted story and dialogue strings.
- All 27 Clow Card names and all 25 episode titles.
- Clock setup screen and the day and weekday indicators on the gameplay HUD.
- Extra menu: MINIGAMES, FORTUNE, PRINT PLAY, and END.
- Minigames menu: SANDWICH, LINE UP, HOTCAKE, and END.
- Fortune: birthday entry, date units, and the LOVE, MONEY, and HEALTH results.
- Print Play: character tabs, the relief selection prompt, the PRINT button in both its normal and selected states, and the confirmation, printing, and printer error messages.

Some episode titles are abbreviated because they must fit the original fixed-length space. For example, "Sakura" may appear as "Saku".

## Known items left in Japanese

- **Title logo:** the original Japanese logo is intentionally retained.
- **Staff credits:** intentionally retained in Japanese, along with the original text in the credits/ending section.
- **Name-entry kana grids:** the hiragana and katakana grids are retained so names can still be entered in Japanese.
- **LINE UP score labels:** ハイスコア (high score) and スコア (score) remain in Japanese.
- The 講談社 publisher credit in the copyright bar is unchanged.

## Game Boy Printer

Print Play is designed for the **Game Boy Printer**, connected with a Game Boy link cable. Without a printer, or in an emulator without Game Boy Printer support, choosing PRINT displays a printer error.

The printer confirmation and error messages are now in English. Actual output on a physical Game Boy Printer has not been tested with this build. For printer hardware errors, refer to the Game Boy Printer manual.

## Building from source

Only Python 3.9 or later is required.

1. Copy your original Rev 2 ROM to `rom/ccs_rev2.gbc`.
2. From the repository root, run:

```
python3 tools/validate_script.py
python3 tools/build_rev2.py
```

The builder checks the source ROM, never modifies it, and writes the translated ROM, both patches, and a build report to `output/`.

| Path | Contents |
|---|---|
| `patch/` | Ready-to-use IPS and BPS patches |
| `script/batches/` | English story script, grouped by ROM bank |
| `script/misc_translations.json` | English Clow Card names and episode titles |
| `tools/` | Patch, build, and validation tools |
| `data/` | Text engine and menu changes inherited from the earlier English patch |
| `tables/` | Character widths for the variable-width font |

In the script, `[BR]` marks a line break. A dialogue box shows up to four lines, and each line should fit within 128 pixels. After changing the script and publishing new patches, replace the files in `patch/` with the newly built ones and update the checksums in this README and in `tools/apply_patch.py`.

## Credits

- **[ShellMan1](https://github.com/ShellMan1)** — Rev 2 translation project, editing direction, and playtesting.
- **AI-assisted translation and ROM hacking** — English script and Rev 2 ROM modifications, produced under ShellMan1's direction.
- **Paco ([@pacocyborg](https://github.com/pacocyborg))** — the earlier [English translation patch](https://github.com/pacocyborg/cardcaptor-sakura-gbc-english), which provided the variable-width text engine, Latin font, interrupt fix, and some initial menu translations.
- **Matt Currie** — [mgbdis](https://github.com/mattcurrie/mgbdis), whose instruction table is bundled under `tools/mgbdis/`.
- **CLAMP, Kodansha, and MTO** — the original characters and game.

This is an unofficial fan project and is not affiliated with or endorsed by the rights holders.

## License

The Rev 2 translation, patches, and tools are released under the MIT License. See [LICENSE](LICENSE), which also carries the MIT notices for the earlier patch by Paco and for mgbdis.

The original game, its characters, and its assets remain the property of their respective rights holders; this license does not cover them.
