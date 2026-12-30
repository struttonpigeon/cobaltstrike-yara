<div align="center">

# Cobalt Strike YARA Rule Pack

**29 detection rules + 1 private helper for Cobalt Strike loaders, beacons, and post-exploitation artifacts**

[![YARA](https://img.shields.io/badge/YARA-4.x%20%7C%20YARA--X-blue?style=flat-square)](https://virustotal.github.io/yara/)
[![Rules](https://img.shields.io/badge/rules-29+1-green?style=flat-square)](#rule-inventory)
[![CS Version](https://img.shields.io/badge/Cobalt%20Strike-4.x%20%28configs%204.2--4.12%20validated%29-red?style=flat-square)](#external-validation)
[![License](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](#license)
[![CI](https://github.com/struttonpigeon/cobaltstrike-yara/actions/workflows/yara-ci.yml/badge.svg)](https://github.com/struttonpigeon/cobaltstrike-yara/actions/workflows/yara-ci.yml)

[Quick Start](#quick-start) | [Supported Inputs](#supported-inputs) | [Rule Inventory](#rule-inventory) | [Methodology](#methodology) | [Testing](#testing) | [Known FPs](#known-false-positives) | [Limitations](#limitations--evasion)

</div>

---

## What This Is

This document was inspired by my wonderful internal red team who should really use the Artifact Kit more ;)

This is a curated set of YARA rules that detect **Cobalt Strike** artifacts across every stage of the attack chain. It covers initial shellcode stagers through serialized beacon configuration blocks (as found in decrypted beacon DLLs and in memory regions that still hold the raw block — not the parsed settings table a running beacon keeps on its heap). Each rule is heavily commented, explaining exactly which bytes are matched and why, making this useful both as a detection toolset and a learning resource.

These rules target default and lightly customised CS 4.x deployments, and they are tested on the real thing: **12 Cobalt Strike 4.11 payloads generated in a licensed lab, all 12 detected** (see [Real 4.11 Payloads](#real-cobalt-strike-411-payloads)). The config rules were also checked against decoded configs from eight public CS 4.2–4.12 test Beacons (see [External Validation](#external-validation)). Not yet sampled: a running beacon's memory, and any CS 3.x build. Operators using a custom Artifact Kit, UDRL, or Sleep Mask Kit will evade many of these signatures — see [Limitations](#limitations--evasion) below.

For those of you whose red team uses CS without obfuscation... COUGH COUGH this is for you.

## Quick Start

> [!IMPORTANT]
> **Scan the original file first, then decode it and scan again.** The two passes catch different things:
>
> - **Cobalt Strike 4.11+ payloads** put a plaintext loader in front of the masked Beacon. The `CobaltStrike_PrependLoader_*` and `CobaltStrike_ArtifactKit_*` rules match the **original** file: raw shellcode, Base64 text, PowerShell payloads, and default Artifact Kit EXEs and DLLs. All 12 real 4.11 payloads tested match without decoding.
> - **Older payloads** hide the Beacon config behind an outer encoding layer. In eight public test Beacons, **0 of 8** original files matched a `core` rule, and **8 of 8** matched once a parser had extracted the config.
>
> **No match does not mean a file is clean.** Memory dumps and scripts can be scanned directly.

### 1. Install YARA and a Beacon parser

| Tool | Windows | Linux | macOS |
|:--|:--|:--|:--|
| YARA | Download `yara-*-win64.zip` from [YARA releases](https://github.com/VirusTotal/yara/releases) and use `yara64.exe` in place of `yara` below | `sudo apt install yara` | `brew install yara` |
| Beacon parser | `pip install dissect.cobaltstrike` | same | same |

[`dissect.cobaltstrike`](https://github.com/fox-it/dissect.cobaltstrike) (Fox-IT) provides the `beacon-dump` and `beacon-xordecode` commands used below.

### 2. Get the rules

```bash
git clone https://github.com/struttonpigeon/cobaltstrike-yara.git
cd cobaltstrike-yara
```

### 3. Scan — pick the path that matches what you have

**A. A suspected payload file (EXE, DLL, `.bin`): scan, decode, scan again**

```bash
# Scan the original file: finds 4.11+ loaders, Artifact Kit output and stagers
yara -w index.yar suspect.bin

# Quick answer: prints the Beacon config if the parser can find one.
# It handles the outer XOR layer and tries every config XOR key, including custom ones.
beacon-dump suspect.bin

# Remove the outer XOR layer, then scan the decoded payload
beacon-xordecode suspect.bin -o decoded.bin
yara -w -t core index.yar decoded.bin
```

If `beacon-dump` prints a config, you are almost certainly looking at a Beacon — the YARA scan then adds watermark and hunt context. If `beacon-xordecode` cannot decode the file, it may use a different transform or not be a Beacon payload: rely on `beacon-dump` and the scan of the original file.

**B. A memory dump or a folder sweep: scan directly**

```bash
yara -w -t core index.yar process_dump.dmp
yara -w -r -t core index.yar /path/to/folder
```

A folder sweep finds 4.11+ payloads, default Artifact Kit files and decoded artefacts, but not the config inside older wrapped payloads — send any suspicious executable through path A.

**C. Scripts (PowerShell, HTA, VBScript): scan directly**

```bash
yara -w -r index.yar /path/to/scripts
```

Leave off `-t core` here. Two `core` rules do match scripts that carry the 4.11 x64 loader (`PrependLoader_x64_Xor35` and `_Base64`), but `CobaltStrike_PowerShell_Template` and the `Generic_*` script rules are tagged `hunt`. The `Generic_*` rules also match Empire, PowerSploit and similar.

> **Handle suspected payloads only in an isolated analysis VM.** Decoding and scanning are static — never execute the file.

### 4. Read the results

Each output line is `RuleName path/to/file`. No output means no rule matched.

| What matched | What to do |
|:--|:--|
| `core` rule | Treat as a likely Beacon config, loader or Artifact Kit file and investigate. |
| `hunt` rule with severity `critical` or `high` | Strong lead; look for corroborating evidence. |
| `hunt` rule with severity `medium` or `low` | Supporting evidence only — never alert on it alone (e.g. `ReflectiveLoader_Code` matches a few normal programs). |

Flags used above: `-w` hides one known "may slow down scanning" warning, `-t core` reports only the ten high-confidence rules (two config, one cracked-watermark, five 4.11 loader and two Artifact Kit rules), and `-r` recurses into folders. Drop `-t core` to see every hunt rule.

### Other ways to run

```bash
# YARA-X (run from the repo root so index.yar includes resolve)
yr scan index.yar /path/to/target

# Compile once, then reuse
yarac index.yar compiled.yarc
yara -w -C -r compiled.yarc /path/to/folder

# One self-contained rule file, for tools that do not follow include lines
# (Velociraptor, Wazuh, osquery's yara table, THOR/Loki custom signatures)
cat rules/*.yar > cobaltstrike_all.yar
```

On Windows PowerShell, build the single file with `Get-Content rules\*.yar | Set-Content cobaltstrike_all.yar`.

## Supported Inputs

What you scan matters more than which rule file you load. 4.11+ payloads match as original files. Older payloads hide their config behind an outer encoding until a parser removes it: in eight public test Beacons, **0 of 8 original files** matched a core rule, while **8 of 8 decoded configs** did.

| Input you scan | Rules that can fire | Notes |
|:--|:--|:--|
| Original payload / delivery file (stageless EXE or DLL, raw `.bin`, PowerShell or Base64 text) | `PrependLoader_*` and `ArtifactKit_*` (4.11+), `BlockApi_*` stagers, `PowerShell_Template`, `ReflectiveLoader_*`, `Generic_*` scripts | Config and watermark rules **cannot** see through the outer payload encoding. "No match" here is not "clean". |
| Decoded Beacon stage (outer encoding removed) | `Beacon_Config_XOR`, `Beacon_Image_Unmasked`, watermark rules, `ReflectiveLoader_*`, `Beacon_DLL_Characteristics` | The config and watermark rules accept any single-byte XOR key, including custom ones (e.g. `0xCC`, `0xAF`). |
| Extracted, decoded config block | `Beacon_Config_Decoded`, `Beacon_Config_Strings`, watermark rules | The most reliable input for the `core` rules. |
| Memory dump file | Config rules (while the raw block is still resident), `Beacon_Image_Unmasked`, `PrependLoader_*`, `Named_Pipes_Default` | Not yet tested on a real beacon dump. The parsed settings table a running Beacon builds on its heap is **not** matched. Whole-dump string co-occurrence can combine evidence from unrelated modules. |
| Live process (`yara index.yar <pid>`) | Rules without `filesize` or MZ checks | Untested. `filesize` is undefined for a PID, so `ReflectiveLoader_*`, `ArtifactKit_*` and the `Generic_*` loaders are not expected to fire. |

To get from an original payload to a decoded stage or config, use a maintained parser — [`dissect.cobaltstrike`](https://github.com/fox-it/dissect.cobaltstrike) (`beacon-dump`, `beacon-xordecode`; commands in [Quick Start](#quick-start)) or Didier Stevens' [`1768.py`](https://blog.didierstevens.com/programs/cobalt-strike-tools/) — then scan the decoded output. Payloads with additional transforms (for example the 4.12 base64/RC4 obfuscation layers) may need the parser's Python API rather than `beacon-xordecode`. Do this statically, in an isolated analysis environment.

## Rule Inventory

| File | Rules | Detection Surface |
|:-----|:-----:|:------------------|
| [`cs_prepend_loader.yar`](rules/cs_prepend_loader.yar) | 6 | **Built from six real CS 4.11 stageless payloads (four x64, two x86).** Prepended loader code (entry sequence, seeded ROR-13 API hashing, syscall-stub builder), the masked-payload header with its 32-byte XOR key, the loader as plain Base64 and in the XOR-35/Base64 form PowerShell payloads carry, and the unmasked Beacon image (`MZAR` header plus Beacon format strings) |
| [`cs_shellcode_stagers.yar`](rules/cs_shellcode_stagers.yar) | 5 | `BlockApi_*`: compound ordered sequences (prologue → PEB walk, MSF + CS variants → ROR-13 API hashing) for x86/x64 raw and embedded stagers, plus the same PEB-walk bytes as Base64, XOR `0x23`, and XOR `0x23` + Base64. **Confirmed on real x64 and x86 stagers.** Shared with Metasploit, hence the framework-neutral name |
| [`cs_reflective_loader.yar`](rules/cs_reflective_loader.yar) | 4+1 | `ReflectiveLoader` parsed export (plain and stdcall-decorated) and name-only variants, PE-header parsing stub, default beacon DLL export name (`pe.dll_name`), `IsPE` private helper |
| [`cs_beacon_config.yar`](rules/cs_beacon_config.yar) | 3 | Config prefix (settings 1, 2, 3, then 4 and 5 **in either order**) decoded and under **any** single-byte XOR key with a same-key check; default C2 URI and spawnto strings |
| [`cs_artifact_kit.yar`](rules/cs_artifact_kit.yar) | 2 | **Built from three real default CS 4.11 Artifact Kit files (x64 EXE, x64 DLL, x86 EXE).** A PE section holding the prepended loader under a random 8-byte XOR key (found by XORing the stored key against the first payload bytes), and the kit's `%c`×13 + `slot-%d` name format string |
| [`cs_named_pipes.yar`](rules/cs_named_pipes.yar) | 2 | Older Artifact Kit pipe-name format string (`MSSE-%d-server`) in PE files; a default pipe name **with its numeric/hex suffix** (`MSSE-<n>-server`, `msagent_<hex>`, `postex_<hex4>`), one name sufficient, in memory, dumps and logs |
| [`cs_powershell_loaders.yar`](rules/cs_powershell_loaders.yar) | 4 | `CobaltStrike_PowerShell_Template` (default Resource Kit template identifiers, gzip one-liner and its `-EncodedCommand` form; identifiers **confirmed on a real 4.11 payload**, the one-liner forms not yet) plus generic, severity-`low` PowerShell/`.NET`/HTA script loaders (match CS + Empire, PowerSploit, Covenant, etc.); the `.NET` rule skips PE files, the PowerShell and HTA rules also scan PEs (a public 4.10 Beacon matched the PowerShell rule); HTA tag tolerates quote/attribute/spacing variation |
| [`experimental/cs_sleep_mask.yar`](experimental/cs_sleep_mask.yar) | (3, not in `index.yar`) | **Not loaded by default** since 2026-12-19: 221 benign file matches and hits on idle processes. frame+XOR-loop heuristic (no observed true positive), ordered `VirtualProtect` protection pairs within 200 bytes (RW→RWX and RW→RX for CS 4.10+ `userwx=false`), `SystemFunction032` RC4 strings (community sleep-obfuscation style, not the default mask) — **noisy, supporting evidence only** |
| [`cs_watermarks.yar`](rules/cs_watermarks.yar) | 3 | Known cracked/leaked watermarks (`core`), watermark 0, and watermark-field presence, each anchored to a verified config prefix, under any single-byte XOR key |

> Every rule is tagged **`core`** (config, cracked-watermark, 4.11 loader and Artifact Kit signatures with low expected FP rate, but see [Known False Positives](#known-false-positives) below) or **`hunt`** (threat-hunting leads that benefit from human triage or corroborating evidence). Each rule also includes a `severity` meta field: **critical** (known-bad indicators like cracked watermarks), **high** (strong structural signatures), **medium** (supporting evidence, use alongside other detections), or **low** (measurably noisy on benign software; never alert on these alone). Rules shared with Metasploit or generic toolkits are documented via the `shared_with` meta field.

## Attack Chain Coverage

```
  DELIVERY                 EXECUTION                POST-EXPLOITATION
  ======================== ======================== ========================
  HTA / VBS wrapper        Shellcode stager         Beacon config block
  PowerShell cradle        Reflective DLL loader    Named pipe comms
  .NET Assembly.Load       PEB walk + API hashing   Sleep mask obfuscation
  Encoded commands         VirtualAlloc + RWX       Watermark / license ID
```

## Methodology

### References Consulted

| Source | Relevance |
|:-------|:----------|
| [MalwareBazaar](https://bazaar.abuse.ch/) | Tagged Cobalt Strike beacon and stager samples |
| [VirusTotal](https://www.virustotal.com/) | Community-tagged samples, behavioral reports |
| [Hybrid Analysis](https://www.hybrid-analysis.com/) | Sandbox execution reports with CS indicators |
| [The DFIR Report](https://thedfirreport.com/) | Full intrusion case studies with IOC sets |
| [Elastic Security Labs](https://www.elastic.co/security-labs) | Memory signature research |
| [SentinelOne Labs](https://www.sentinelone.com/labs/) | CS internals deep dives |
| [CobaltStrikeParser](https://github.com/Sentinel-One/CobaltStrikeParser) | Config field definitions and TLV layout |
| [1768.py](https://blog.didierstevens.com/programs/cobalt-strike-tools/) | Beacon config decoding methodology |

> **Note:** Reference URLs were re-checked on 2026-12-30, and dead or moved links replaced. The cobaltstrike.com, helpsystems.com, medium.com and sentinelone.com pages refuse automated checks and were not confirmed.

### Pattern Extraction Process

1. **Disassemble** — identify byte sequences characteristic of Cobalt Strike. Some patterns (PEB walk, ROR-13 hashing) are shared with Metasploit's block\_api shellcode; `shared_with` metadata notes this where applicable.
2. **Cross-reference** — check stability using public reports and decoded configs. Patterns marked `[sample]` in the rule comments were taken from real 4.11 payloads; see [Real 4.11 Payloads](#real-cobalt-strike-411-payloads).
3. **Cover the encodings** — config and watermark rules try every single-byte XOR key and check that the same key is used throughout; loader and stager rules also cover Base64 and the XOR `0x23` form PowerShell payloads use.
4. **Layer conditions** — combine several strings, or one long distinctive sequence, with structural checks to prevent noise from partial byte collisions.

## Test Samples

[`samples/known_hashes.txt`](samples/known_hashes.txt) lists the SHA-256 hashes, provenance and per-representation results for the real lab payloads and public test Beacons below, plus the format for contributing more. No sample files are stored in this repository. To validate a sample you have obtained from a public repository:

```bash
# Download a sample from MalwareBazaar
curl -X POST https://mb-api.abuse.ch/api/v1/ \
  -d "query=get_file&sha256_hash=<HASH>" -o sample.zip

# Unzip (password: infected) in an isolated environment
unzip -P infected sample.zip

# Test against all rules
yara index.yar sample.bin
```

> **Handle all samples in an isolated analysis VM. Never execute on production systems.**

### Real Cobalt Strike 4.11 Payloads

Generated by the author in a licensed training lab with Cobalt Strike 4.11, and scanned statically on libyara 4.5.4. Hashes and details are in [`samples/known_hashes.txt`](samples/known_hashes.txt); the payloads themselves are not redistributed.

| Payload | Samples | Detected | Rules that match the original file |
|:--|:--:|:--:|:--|
| Stageless x64 (System Call = None, Direct, Indirect) | 4 | 4 | `PrependLoader_x64`, `PrependLoader_MaskedPayload` |
| Stageless x86 | 2 | 2 | `PrependLoader_x86`, `PrependLoader_MaskedPayload` |
| PowerShell, x64 | 1 | 1 | `PowerShell_Template`, `PrependLoader_x64_Xor35`, `Generic_DotNet_Assembly_Loader` |
| Default Artifact Kit (x64 EXE, x64 DLL, x86 EXE) | 3 | 3 | `ArtifactKit_Xor8_Payload`, `ArtifactKit_Slot_Format` |
| HTTP stagers, x64 and x86 | 2 | 2 | `BlockApi_Shellcode_Stager_x64` / `_x86` |

Two of the x64 stageless Beacons were also unmasked in memory; both match `Beacon_Config_XOR`, `Beacon_Image_Unmasked` and `Watermark_Setting_Present`. The rules were written from these samples, so this shows they work on default 4.11 output, not how they do against customised payloads. Four of the six stageless payloads were checked on their first 16 KB, and the PowerShell payload on excerpts.

### External Validation

An independent review at commit `84c3ccf` (2026-11-10) statically scanned eight public test Beacons from the [`fox-it/dissect.cobaltstrike`](https://github.com/fox-it/dissect.cobaltstrike/tree/fb1a38e779d2e4fd68c3d9b4a8d001c704e992bc/tests/beacons) test suite (parser-estimated CS 4.2, 4.3, 4.4, 4.10 and 4.12; x86 and x64). Nothing was executed.

| Representation | Result |
|:--|:--|
| Original payload files | 0/8 matched a `core` rule; 1/8 matched hunt rules only |
| Decoded stages, default key `0x2E` | `Beacon_Config_XOR2E` matched every fully decoded stage |
| Decoded stages, custom keys `0xCC` / `0xAF` | No config match (custom keys unsupported) |
| Extracted decoded configs | 8/8 matched `Beacon_Config_Decoded`; 8/8 matched `Watermark_Setting_Present` |

Rule names and results are as observed at that commit. Since then `Beacon_Config_XOR2E` has been replaced by `Beacon_Config_XOR`, which accepts any single-byte key, and the watermark rules were rewritten. The eight Beacons **have not been re-scanned** with the current rules. Hashes and exact matches are in [`samples/known_hashes.txt`](samples/known_hashes.txt).

## Testing

[`tests/run_tests.py`](tests/run_tests.py) compiles every rule file (including `experimental/`) plus `index.yar`, then checks that each blob in `test_blobs/` produces **exactly** the rules listed in [`tests/expected.json`](tests/expected.json) (an empty list is a negative test). It also fails if a rule has neither a positive blob nor an entry in `pending_positive_fixtures`, so coverage gaps stay visible.

```bash
pip install yara-python && python tests/run_tests.py --engine libyara
pip install yara-x      && python tests/run_tests.py --engine yarax
```

[`.github/workflows/yara-ci.yml`](.github/workflows/yara-ci.yml) runs both engines on every push to `main` and on every pull request.

> **Current coverage:** 20 of 29 rules have an in-repo positive fixture, including every `core` rule. Fixtures other than `test_*.bin` are generated by [`tests/gen_fixtures.py`](tests/gen_fixtures.py): config blocks in both field orders under keys `0x2E`, `0x69` and `0xCC`, short loader excerpts from the 4.11 lab samples, a minimal PE with the Artifact Kit layout, and negatives (mixed XOR keys, pipe names in prose). Fixtures derived from public, hashed samples are still the most valuable contribution.

libyara 4.5.4 reports "may slow down scanning" for `$section_iter` (`cs_reflective_loader.yar`) and, in the experimental folder, `$frame_loop_x86`. YARA-X reports "potentially slow loop" for the rules that loop over config-prefix or header matches; each of those loops is bounded by a match-count guard (`#s1 < 256`, `#hdr < 1024`). The remainder of this paragraph describes the experimental sleep-mask rules. The `$protection_pair_*` jumps are capped at 200 bytes on purpose: at 512 bytes, a 1 MiB buffer of repeated protection-setup fragments took ~4.6 s in YARA-X 1.23 (~0.08 s at 200).

## Known False Positives

**Current pack, measured 2026-12-30** with libyara 4.5.4 against **53,606 benign files** (`.dll`, `.exe`, `.sys` and script files) from `System32`, `SysWOW64`, `Microsoft.NET`, `Program Files` and `Program Files (x86)` on Windows 11, so third-party software is included:

| Rule | Benign matches | Examples |
|:-----|:--------------:|:---------|
| `CobaltStrike_ReflectiveLoader_Code` | 4 | `wpfgfx_v0300.dll`, Overwolf `OWAgent.dll` and `OWUtils.dll` |
| All 28 other rules, including every `core` rule | **0** | |

**Experimental rules, measured 2026-11-10** against 13,546 benign files from `System32`, `SysWOW64`, `Microsoft.NET` and PowerShell 7. These are not loaded by `index.yar`:

| Rule | Benign matches | Examples | Why it matches |
|:-----|:--------------:|:---------|:---------------|
| `CobaltStrike_SleepMask_VirtualProtect` | **110** | `combase.dll`, `lsasrv.dll`, `urlmon.dll`, `dbghelp.dll` | `VirtualProtect`/`Sleep` are imported by most PEs, and the protection-constant/indirect-call pattern is ordinary compiler output (156 with the previous 512-byte gap) |
| `CobaltStrike_SleepMask_RC4_SystemFunction032` | 6 | `KernelBase.dll`, `apphelp.dll`, `netlogon.dll` (x64 + WoW64) | Contain all three API-name strings; PE files that export `SystemFunction032` (e.g. `advapi32.dll`) are excluded |

The sleep-mask rules are supporting evidence only — corroborate with config-block or stager matches before escalating.

> **Note:** This is one Windows 11 machine. Testing against other offensive frameworks (Metasploit, Sliver, Brute Ratel) has not been performed; the `BlockApi_*` rules are expected to match Metasploit. Community contributions of FP test results are welcome.

## Limitations & Evasion

These rules catch **default and lightly modified** deployments. Mature operators evade them with:

| Technique | Effect |
|:----------|:-------|
| **Malleable C2 profiles** | Custom URIs, headers, and pipe names replace all defaults |
| **Customised Artifact Kit** | Recompiles loader with custom code, removing default byte patterns |
| **Sleep Mask Kit mods** | Custom encryption replaces XOR/RC4 |
| **UDRL** (User-Defined Reflective Loader) | Replaces the entire reflective loading mechanism |
| **Process injection diversity** | Avoids default fork-and-run |
| **Profile obfuscation** (e.g., SourcePoint) | Generates unique profiles per engagement |

### Recommended Complementary Defenses

- **ETW telemetry** — monitor `NtAllocateVirtualMemory`, `NtCreateThreadEx`, `RtlCreateUserThread`
- **Memory scanning** — [BeaconEye](https://github.com/CCob/BeaconEye), [Hunt-Sleeping-Beacons](https://github.com/thefLink/Hunt-Sleeping-Beacons)
- **Network signatures** — JA3/JA3S fingerprinting, HTTP profile anomaly detection
- **Behavioral rules** — Sigma rules for process injection, named pipe creation, PowerShell abuse

## Project Structure

```
cobaltstrike-yara/
├── README.md
├── index.yar                       # Includes every rule file
├── .github/workflows/yara-ci.yml   # CI: libyara + YARA-X test matrix
├── tests/
│   ├── run_tests.py                # Compile + exact-match blob tests
│   ├── gen_fixtures.py             # Generates the synthetic test blobs
│   └── expected.json               # Expected rules per blob, pending fixtures
├── rules/
│   ├── cs_shellcode_stagers.yar    # Shellcode stager prologues
│   ├── cs_reflective_loader.yar    # Reflective DLL injection
│   ├── cs_beacon_config.yar        # Encoded + decoded beacon configs
│   ├── cs_artifact_kit.yar         # Artifact Kit EXE/DLL: XOR-8 masked payload, slot-%d format
│   ├── cs_named_pipes.yar          # SMB beacon & post-ex pipes
│   ├── cs_powershell_loaders.yar   # PowerShell / .NET / HTA loaders
│   ├── cs_prepend_loader.yar       # CS 4.11+ prepended loader, masked payload, Beacon image
│   └── cs_watermarks.yar           # Cracked license watermarks
├── experimental/
│   └── cs_sleep_mask.yar           # Noisy sleep-mask hunts, not in index.yar
├── samples/
│   └── known_hashes.txt            # Lab and public sample hashes, with results
└── test_blobs/                     # Synthetic test blobs for pattern matching validation
```

## Contributing

Contributions welcome. To add a rule:

1. Fork this repo
2. Add your rule to the appropriate `.yar` file (or create a new one for a new detection surface)
3. Include `meta:` fields: `description`, `author`, `date`, `reference`, `severity`, `tlp` (and `status = "experimental"` for heuristics with no observed true positive)
4. Comment the byte patterns — explain **what** each sequence is in the disassembly
5. Test against at least one known CS sample and one non-CS sample, add any new test blob to `tests/expected.json`, and make sure `python tests/run_tests.py --engine libyara` and `--engine yarax` both pass
6. Open a PR with the sample hash(es) you validated against

## Changelog

### 2026-12-30 — documentation corrected

- No rule logic changed. README, sample notes, rule comments and `validation` metadata now reflect the 12 real CS 4.11 payloads instead of describing the rules as largely unsampled.
- Quick Start now says to scan the original file **before** decoding it: the 4.11 loader and Artifact Kit rules match the original.
- Full current pack re-measured on 53,606 benign files: 4 matches, none from a `core` rule.
- Replaced dead Didier Stevens links and a moved Mandiant link; removed rule names that no longer exist from the expected-match list.

### 2026-12-20 — Artifact Kit, PowerShell template, second x86 build

- The default CS 4.11 Artifact Kit x64 EXE and DLL matched **nothing** in the pack: the payload sits in `.data` under a random 8-byte XOR key, and the kit no longer uses the `MSSE-%d-server` format. Added `cs_artifact_kit.yar` with `CobaltStrike_ArtifactKit_Xor8_Payload` and `CobaltStrike_ArtifactKit_Slot_Format` (both `core`; 0 hits on 22,027 benign PE files).
- `CobaltStrike_PowerShell_Template` is now sample-verified against a default 4.11 PowerShell payload. That template names its buffer `$v_code`, not `$var_code`; the rule accepts both.
- A second x86 stageless build has a loader byte-identical to the first, so `CobaltStrike_PrependLoader_x86` no longer rests on one sample.
- An x86 Artifact Kit EXE has the same layout, confirming the x86 branch of `CobaltStrike_ArtifactKit_Xor8_Payload` (three kit files sampled).
- Real x64 and x86 HTTP stagers match all five `BlockApi_Shellcode_Stager_*` rules (raw, embedded, Base64, XOR-35). Hex-text and C-array forms are not covered.
- Pack is now 29 rules + 1 helper, 20 with a fixture.

### 2026-12-20 — syscall variants and x86

- x64 payloads built with System Call = None and Direct have loaders byte-identical to the Indirect sample: four x64 builds now agree, and the syscall setting does not change the loader.
- Added `CobaltStrike_PrependLoader_x86` (`core`, one sample): the x86 loader is different code with the same header layout and hash seed. Pack is now 27 rules + 1 helper, 18 with a fixture.

### 2026-12-20 — second 4.11 sample

- A second, separately generated CS 4.11 x64 stageless payload has a **byte-identical loader** (0x2775 bytes) to the first; only the XOR key and Beacon differ. The loader rules are therefore not tied to one build. Both samples had syscalls enabled; System Call = None and x86 are still unsampled.
- Added `CobaltStrike_PrependLoader_x64_Base64` (`core`): the loader as plain Base64 text, which the second sample showed was unmatched. Pack is now 26 rules + 1 helper; 17 have an in-repo positive fixture; `-t core` reports seven rules.
- The two samples use different config field orders (1-2-3-5-4 and 1-2-3-4-5), confirming that both must be accepted.

### 2026-12-19 — rules rebuilt around a real 4.11 payload

A real Cobalt Strike 4.11 x64 stageless payload (lab-generated, hash in `samples/known_hashes.txt`) matched **no rule** in any form. It now matches in every form: PowerShell text, XOR-35 bytes, raw shellcode, embedded in a buffer, and unmasked.

**Fixed**

- Config rules required field order 1-2-3-4-5. The real 4.11 config is 1-2-3-**5-4**, so they missed it even after decoding. Both orders are accepted.

**Added**

- `cs_prepend_loader.yar`: `CobaltStrike_PrependLoader_x64`, `_MaskedPayload`, `_x64_Xor35` (all `core`) and `CobaltStrike_Beacon_Image_Unmasked`.
- `CobaltStrike_Beacon_Config_XOR`: any single-byte key, same-key check across the TLV headers.
- `BlockApi_Shellcode_Stager_Encoded`: stager bytes as Base64, XOR `0x23`, and both.
- `CobaltStrike_PowerShell_Template` (not sample-verified).
- `tests/gen_fixtures.py` and 14 generated fixtures; fixture coverage 4 → 16 rules.

**Breaking**

- `CobaltStrike_Beacon_Config_XOR69` / `_XOR2E` and `CobaltStrike_Watermark_XOR69` / `_XOR2E` are replaced by the any-key rules.
- `CobaltStrike_Shellcode_Stager_*` → `BlockApi_Shellcode_Stager_*`, severity `medium` (they match Metasploit equally).
- `CobaltStrike_Named_Pipes_Strings_Only` removed; `CobaltStrike_Named_Pipes_Default` now needs the pipe's numeric/hex suffix and fires on a single name.
- Sleep-mask rules moved to `experimental/` and out of `index.yar`.
- `CobaltStrike_Watermark_Cracked_Common` is now tagged `core`. Generic script rules are severity `low`. `tlp` is `clear`.

**Not done**

- No rule for the parsed settings table on a running Beacon's heap; a prototype hit benign driver files and needs real memory to tune.
- The loader rules rest on one sample. Other 4.11+ builds, x86, and loader options are unverified.

### 2026-11-10 — decode-first Quick Start

- Quick Start rewritten around the real workflow: install YARA and `dissect.cobaltstrike`, decode payload files with `beacon-dump` / `beacon-xordecode` before scanning, scan dumps and scripts directly, start with `-t core`, and how to read the results. Added a single-file bundle command for tools that do not follow `include` lines.

### 2026-11-10 — review hardening

**Breaking**

- Removed `CobaltStrike_Shellcode_Stager_Generic`. It required plaintext WinInet names and one exact User-Agent, so it could essentially never match hash-resolving stagers. Update any references to it.
- `CobaltStrike_Watermark_Cracked_Common` now requires the config prefix before the watermark (a standalone 10-byte watermark TLV no longer matches), and watermark `0` moved to the new `CobaltStrike_Watermark_Zero` (severity `high`).

**Added**

- `CobaltStrike_ArtifactKit_Pipe_Format` — default Artifact Kit pipe-name format string in PE files.
- `index.yar`, `tests/run_tests.py`, `tests/expected.json`, CI for libyara and YARA-X.
- [Supported Inputs](#supported-inputs) table, [External Validation](#external-validation) results, and public test-Beacon hashes in `samples/known_hashes.txt`.

**Changed**

- `CobaltStrike_ReflectiveLoader_Export` also matches stdcall-decorated exports (`_ReflectiveLoader@4`).
- `CobaltStrike_Beacon_DLL_Characteristics` checks the parsed export-directory name (`pe.dll_name`) on x86 and x64 instead of free text plus generic return bytes.
- `CobaltStrike_SleepMask_VirtualProtect`: protection-pair gap 512 → 200 bytes (YARA-X stress case ~4.6 s → ~0.08 s per MiB; benign matches 156 → 110); severity `low`.
- `CobaltStrike_SleepMask_RC4_SystemFunction032` excludes PE files that export `SystemFunction032`, without dropping raw dumps.
- `CobaltStrike_SleepMask_XOR_Stub` marked experimental, severity `low`.
- `CobaltStrike_Named_Pipes_Default` no longer has a 50 MB cap, so large dumps and live-process scans are not silently skipped.
- `Generic_DotNet_Assembly_Loader` skips PE files (25 benign matches → 0); `Generic_HTA_VBS_Loader` accepts quote, attribute-order and spacing variations of the VBScript tag.
- `_Embedded` stager rules use a constant-time offset check instead of a loop over every match.
- Documentation corrected throughout: scope, versions, false-positive measurements and comments.

## References

- [The DFIR Report — Cobalt Strike, a Defender's Guide (2021)](https://thedfirreport.com/2021/08/29/cobalt-strike-a-defenders-guide/)
- [Elastic Security Labs — Detecting Cobalt Strike with Memory Signatures](https://www.elastic.co/blog/detecting-cobalt-strike-with-memory-signatures)
- [SentinelOne — CobaltStrikeParser](https://github.com/Sentinel-One/CobaltStrikeParser)
- [Didier Stevens — Cobalt Strike Tools](https://blog.didierstevens.com/programs/cobalt-strike-tools/)
- [Mandiant — Defining Cobalt Strike Components](https://cloud.google.com/blog/topics/threat-intelligence/defining-cobalt-strike-components)
- [Unit 42 — Cobalt Strike Malleable C2](https://unit42.paloaltonetworks.com/cobalt-strike-malleable-c2/)
- [Michael Koczwara — Cobalt Strike Watermark Analysis](https://michaelkoczwara.medium.com/cobalt-strike-watermark-analysis-bc0aecec28cd)
- [Stephen Fewer — Reflective DLL Injection](https://github.com/stephenfewer/ReflectiveDLLInjection)

## License

MIT License. These rules are released for defensive security research and incident response.

---

<div align="center">

**If this helped your detection engineering or incident response work, consider giving it a star.**

</div>
