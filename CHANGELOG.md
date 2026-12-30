# Changelog

## 2026-12-29 — Rev 2 English translation

### Translation
- Translated all 2,809 story and dialogue strings for Revision 2.
- Translated 27 Clow Card names and 50 episode-title fragments (25 titles).
- Translated the clock setup screen and the day and weekday HUD indicators.
- Translated the Extra and Minigames menus using the game's existing 8×8 Clock Set font.
- Translated the Fortune birthday prompt, date units, and result labels.
- Translated Print Play tabs, the relief selection prompt, and both states of the PRINT button.
- Translated the Print Play confirmation dialog, printing status, and all printer error messages.

### Fixes
- Ported the English variable-width text engine and interrupt fix to Revision 2.
- Fixed garbled labels in the Minigames submenu by moving the Extra menu glyphs to separate sprite tiles.
- Restored the Fortune birthday cursor data and aligned the Fortune result labels.
- Restricted the Extra menu glyph loader so it no longer corrupts the selected PRINT button.

### Unchanged by decision
- Retained the Japanese title logo, staff credits, and name-entry kana grids.

### Packaging
- Added IPS and BPS patches for the original Rev 2 ROM, both verified to reproduce the same translated ROM.
