# FlirtAnalyzer — FLIRT signatures as a Ghidra 12.2 auto-analyzer

Adds an analyzer, **FLIRT Signatures**, that applies IDA-format `.sig` files (v5–v10, plain or
compressed; IDA's own or any other tool's) during auto-analysis. Nothing to run by hand: import
a binary, analyze, and library functions are named.

## Install

Download the zip from [Releases](../../releases) (or build it, below), then in Ghidra 12.2:
*File → Install Extensions → +* → `ghidra_12.2_PUBLIC_<date>_FlirtAnalyzer.zip`, restart Ghidra.
The zip only installs into Ghidra 12.2; for another version, build against that install.

Signatures are read from:

1. the bundled set (`data/sigs`: Delphi 2–XE4 Win32 RTL/VCL and XE2–XE4 Win64 System, built
   from the [IDR](https://github.com/crypto2011/IDR) knowledge bases; see *Credits*);
2. `%APPDATA%\ghidra\ghidra_12.2_PUBLIC\flirt_signatures\` (default of *Signature locations*);
   drop your own or IDA's `.sig` files there, sub-folders are searched too;
3. anything else you list in *Signature locations* (files or folders, `;`-separated).

## How it works

* Runs right **after Function ID** (priority `FUNCTION_ID_ANALYSIS`; FID is just before it), so:
  * FLIRT's reference checks can use FID's names,
  * a unique FLIRT match replaces `FID_conflict:` names and FID's alternative labels and removes
    the *Function ID Conflict* bookmark,
  * the short functions FID skips get named.
* **Picks the signatures itself**: every compatible `.sig` (header arch and 32/64-bit checked
  against the program) is scored by how many function entries its patterns match, then:
  * *Best match*: only the top one,
  * *Best match + gap fill* (default): the top one, then each other signature that matches at
    least *Minimum matches* (10) and 5% of the top score of functions not yet matched,
  * *All*: every signature with at least *Minimum matches* hits, best first.

  Earlier signatures win; later ones only handle entries the earlier ones left alone.
* Names are set with source *Analysis*. User-set and imported names are never changed; names
  from other analyzers (FID) are kept unless *Replace other analysis names* is on. Ambiguous
  matches and disagreements get a `FLIRT` analysis bookmark.
* *Program Information* records what was applied (`FLIRT Signatures Applied`,
  `FLIRT Signature Files`). If analysis later adds memory, the analyzer reuses those signatures
  for the new part instead of choosing again.
* Also available as *Analysis → One Shot → FLIRT Signatures*.

Options (*Analysis → Auto Analyze → FLIRT Signatures*): bundled sigs on/off, signature locations,
selection mode, minimum matches, replace analysis names, resolve FID conflicts, create functions
at call targets, bookmarks, library comment, report file (appends `addr<TAB>action name` lines).
Ghidra keeps analysis options per program; the analyzer also saves the last values you set
(all but the report file) as user preferences, so new imports and later sessions start from
them instead of the built-in defaults.

## Test results (headless, Ghidra 12.2)

| binary | setup | result |
|---|---|---|
| DelphiDoom `Launcher.exe` (D7) | FLIRT only | D7 sig chosen automatically (1983 hits vs D6 1716, others < 1160); 1960 / 2329 functions named, 1.9 s |
| same | FID only (Delphi `.fidb` built from the same IDR KBs, not included) | 2010 named, 86 `FID_conflict` |
| same | FID + FLIRT | 2111 named, 23 `FID_conflict`; FLIRT confirmed 1796 FID names, resolved 63 conflicts, named 101 more, 1 disagreement (kept FID's) |
| DelphiCodeCoverage Win64 | FLIRT only | only the 3 Win64 sigs eligible; XE2 chosen, 618 named |
| `plink.exe` (MSVC, x64) | FLIRT only | 0 hits, nothing applied |

`test\run_test.ps1` repeats these on your own binaries
(`-Exe <file> -Tag <name> [-Fidb <file.fidb>] [-Ghidra <dir>]`). It installs the built zip into a
throwaway Ghidra settings folder (`test\work`, APPDATA redirected), so your own Ghidra profile is
not touched.

## Build

Requires JDK 25 (as Ghidra 12.2 does) and Gradle 9.

```
$env:GHIDRA_INSTALL_DIR = '<path to ghidra_12.2_PUBLIC>'
gradle
```

Output: `dist\ghidra_12.2_PUBLIC_<date>_FlirtAnalyzer.zip`.

## Credits

The bundled signatures in `data/sigs` are derived from the knowledge bases of
[IDR (Interactive Delphi Reconstructor)](https://github.com/crypto2011/IDR) by crypto, MIT
License; its notice is in `data/sigs/IDR-LICENSE.txt`. The `.sig` format handling follows the
public reverse-engineering of the format (rizin `librz/sign/flirt.c`).
