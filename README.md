# YARAForge

> **Custom YARA Rule Collection and File Scanner for Malware Detection**

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![YARA Engine](https://img.shields.io/badge/YARA-Pure%20Python-green.svg)](yaraforge/engine/)
[![Rules](https://img.shields.io/badge/Rules-48%2B-red.svg)](yaraforge/rules/)
[![Author](https://img.shields.io/badge/author-marez8505-blueviolet.svg)](https://github.com/marez8505)

---

## What is YARA?

YARA is the de facto standard for malware classification and indicator-of-compromise detection.
Created by Victor Alvarez at VirusTotal, YARA lets analysts write rules that describe malware
families based on **textual or binary patterns** — everything from specific strings an author
forgot to strip, to byte-level signatures of encryption routines.

### Why YARA Matters

Every serious security team uses YARA:

| Organization | How They Use YARA |
|---|---|
| **VirusTotal** | Scans every uploaded file against thousands of community rules |
| **CISA / US-CERT** | Publishes YARA rules in security advisories for threat hunting |
| **MITRE ATT&CK** | YARA used alongside ATT&CK techniques for behavioral mapping |
| **EDR Vendors** | CrowdStrike, SentinelOne, Carbon Black all use YARA internally |
| **SOC/IR Teams** | Hunt for APT IOCs across enterprise endpoints during incidents |
| **Malware Researchers** | Classify and cluster malware families by shared code patterns |

A rule that looks for `"vssadmin delete shadows"` with `"CryptEncrypt"` can detect ransomware
families that share behavioral code even when their network infrastructure changes — something
hash-based detection cannot do.

---

## Features

- **Pure Python YARA Engine** — No compiled C extensions. Implements the YARA specification
  from scratch: rule parsing, string matching (text/hex/regex), and condition evaluation.
  This is more impressive than being a library wrapper.

- **48+ Production-Grade Rules** — Organized by malware family and technique, written with
  realistic patterns and MITRE ATT&CK mappings.

- **Rule Generator** — Point YARAForge at a suspicious binary and it extracts unique strings,
  byte patterns, and entropy characteristics to draft a new rule automatically.

- **Rule Validator** — Checks rules for syntax errors, overly broad conditions, short strings
  prone to false positives, and performance anti-patterns.

- **Forensic Reports** — Dark-themed HTML reports with severity distributions, matched string
  offsets, file metadata (MD5/SHA-256/entropy), and MITRE ATT&CK references.

- **CLI Interface** — `scan`, `generate`, `validate`, `list`, `report`, `demo` commands.

---

## Architecture

```
YARAForge/
│
├── yaraforge/
│   ├── engine/                    ← Pure Python YARA engine
│   │   ├── rule_parser.py         Rule lexer + recursive-descent parser
│   │   ├── rule_compiler.py       Pre-compiles patterns for fast scanning
│   │   ├── matcher.py             File scanner: runs rules against bytes
│   │   ├── condition_evaluator.py Pratt parser for condition expressions
│   │   └── string_matcher.py      Boyer-Moore text + hex/regex matching
│   │
│   ├── rules/                     ← YARA rule library (48+ rules)
│   │   ├── malware/               Ransomware, Trojans, RATs, Miners
│   │   ├── techniques/            Packers, Shellcode, PowerShell, Persistence
│   │   ├── file_types/            PE/ELF, Documents, Scripts
│   │   └── indicators/            IOCs, Crypto wallets, Data theft
│   │
│   ├── rule_generator.py          Auto-generates rules from samples
│   ├── rule_validator.py          Validates rule quality and syntax
│   ├── scanner.py                 Orchestrates scanning operations
│   ├── report_generator.py        HTML + JSON forensic reports
│   └── utils.py                   Entropy, hashing, string extraction
│
├── sample_files/                  ← Synthetic test samples
├── tests/                         ← Unit tests
└── README.md
```

**Data Flow:**
```
.yar files ──► RuleParser ──► YARARule objects
                                     │
                               RuleCompiler
                                     │
                             CompiledRule objects
                                     │
File(s) ──► Matcher ──► StringMatcher + ConditionEvaluator ──► RuleMatch list
                                                                       │
                                                           ReportGenerator ──► HTML/JSON
```

---

## Installation

```bash
git clone https://github.com/marez8505/YARAForge.git
cd YARAForge
pip install -r requirements.txt
```

**Requirements:** Python 3.8+ | `jinja2` (HTML reports only)

---

## Quick Start

```bash
# Run the demo
python -m yaraforge demo

# Scan a suspicious file
python -m yaraforge scan --target ./malware_sample.exe

# Scan a directory recursively
python -m yaraforge scan --target ./evidence/ --recursive --output ./reports/

# Generate a rule from a sample
python -m yaraforge generate --sample ./suspicious.bin --output ./new_rule.yar

# Validate all rules
python -m yaraforge validate --rules ./yaraforge/rules/

# List all rules
python -m yaraforge list --rules ./yaraforge/rules/ --format table
```

---

## CLI Reference

### `scan`
```
python -m yaraforge scan --target <path> [options]

Options:
  --rules, -r     Rules file or directory (default: built-in rules)
  --recursive, -R Recursively scan subdirectories
  --output, -o    Output directory for HTML/JSON reports
  --max-size      Maximum file size in MB (default: 50)
  --quiet, -q     Suppress matched string details
```

**Example output:**
```
[*] Loading rules from: yaraforge/rules/
[+] Loaded 48 rules
[*] Scanning: evidence/
------------------------------------------------------------
[*] Scanned 12 files (3 matches) @ 45 files/s

[+] Scan complete in 0.27s
    Files scanned:  12
    Matches found:  3

  MATCHES:
------------------------------------------------------------
  [CRITICAL ] Ransomware_Generic_Encryption_Behavior
              File: readme.bin (2.1 KB)
              Desc: Detects generic ransomware encryption behavior
              MITRE: T1486 - Data Encrypted for Impact
              Matched strings:
                $note1 @ 0x00000004: 'README_TO_DECRYPT'
                $api1  @ 0x00000041: 'CryptEncrypt'
                $shadow1 @ 0x00000067: 'vssadmin delete shadows'

  [HIGH     ] Webshell_PHP_Generic
              File: shell.php (512 B)
              Desc: Detects PHP web shells via command execution functions
```

### `generate`
```
python -m yaraforge generate --sample ./suspicious.bin --output ./rule.yar

Options:
  --name, -n      Rule name (auto-derived from filename if omitted)
  --author, -a    Author name (default: Edward Marez)
```

**Generated rule example:**
```yara
/*
 * Auto-generated YARA rule by YARAForge
 * Source file: suspicious.bin
 * Generated: 2026-03-31 14:23:01 UTC
 * File type: PE Executable
 * Entropy: 6.8421 (high (possibly packed))
 * MD5: a1b2c3d4e5f6...
 */

rule Generated_suspicious : generated pe {
    meta:
        author = "Edward Marez"
        description = "Auto-generated rule from sample: suspicious.bin"
        date = "2026-03-31"
        severity = "unknown"

    strings:
        $hex_1 = { 4D 5A 90 00 03 00 00 00 04 00 00 00 FF FF 00 00 }
        $s1 = "CreateRemoteThread" // Score: 5, offset: 0x2A0
        $s2 = "VirtualAllocEx"     // Score: 5, offset: 0x2B4
        $s3 = "WriteProcessMemory" // Score: 4, offset: 0x2C8

    condition:
        uint16(0) == 0x5A4D and
        filesize > 1024 and filesize < 20971520 and
        $hex_1 at 0 and
        2 of ($s*)
}
```

---

## Rule Library

| Category | File | Rules | Description |
|---|---|---|---|
| **Malware** | `ransomware.yar` | 5 | Encryption behavior, WannaCry, Ryuk, LockBit |
| **Malware** | `trojans.yar` | 5 | Generic RAT, AsyncRAT, njRAT, reverse shells, droppers |
| **Malware** | `cryptominers.yar` | 3 | XMRig, Stratum protocol, JS browser miners |
| **Malware** | `webshells.yar` | 4 | PHP, China Chopper, ASPX, JSP web shells |
| **Techniques** | `packers.yar` | 4 | UPX, MPRESS, Themida, generic PE anomalies |
| **Techniques** | `shellcode.yar` | 4 | NOP sleds, GetPC, XOR encoder, Metasploit patterns |
| **Techniques** | `powershell.yar` | 4 | Encoded commands, download cradles, AMSI bypass, credential theft |
| **Techniques** | `persistence.yar` | 4 | Registry Run keys, Scheduled tasks, WMI, Services |
| **File Types** | `executables.yar` | 4 | Anti-debug, Process injection, Suspicious imports, ELF rootkits |
| **File Types** | `documents.yar` | 3 | VBA macros, OOXML macro-enabled, PDF JavaScript |
| **File Types** | `scripts.yar` | 3 | Obfuscated JS, VBScript droppers, Batch malware |
| **Indicators** | `suspicious_strings.yar` | 3 | Tor C2, Anti-analysis, Credential access |
| **Indicators** | `crypto_indicators.yar` | 3 | Bitcoin/Monero wallets, Mining config |
| **Indicators** | `data_theft.yar` | 4 | FTP exfil, DNS tunneling, Clipboard stealing, Email harvesting |
| **TOTAL** | | **53** | |

---

## Rule Writing Guide

### Anatomy of a YARA Rule

```yara
rule RuleName : tag1 tag2 {
    meta:
        author = "Edward Marez"
        description = "What this rule detects"
        severity = "critical"        // critical/high/medium/low
        date = "2026-03-31"
        mitre_attack = "T1486 - Data Encrypted for Impact"
        reference = "https://attack.mitre.org/techniques/T1486/"

    strings:
        // Text strings — case-insensitive, wide, or fullword
        $s1 = "malicious string" nocase
        $s2 = "DLL injection" nocase wide

        // Hex strings — with wildcards
        $h1 = { 4D 5A 90 00 ?? ?? 00 00 }  // MZ header with wildcards
        $h2 = { DE AD BE EF (01 | 02 | 03) }  // Alternation

        // Regex strings
        $r1 = /\b[0-9a-f]{32}\b/  // MD5 hash pattern

    condition:
        // Show your knowledge here — not just "any of them"
        any of ($s*) and $h1 at 0 and filesize < 5MB
}
```

### Writing Effective Conditions

**Bad (too broad):**
```yara
condition:
    any of them  // Matches if ANY one string appears — likely false positives
```

**Good (specific):**
```yara
condition:
    // Require the PE header + at least 2 network strings + 1 injection API
    uint16(0) == 0x5A4D and
    2 of ($net*) and
    any of ($inject*)
```

**Better (with context):**
```yara
condition:
    // Only match if file is small (typical for shellcode) AND uses GetPC technique
    filesize < 10KB and
    (any of ($getpc*) or $nop_sled) and
    #shellcode_str > 2
```

### String Modifier Reference

| Modifier | Effect | Example |
|---|---|---|
| `nocase` | Case-insensitive match | `"powershell" nocase` |
| `wide` | Match as UTF-16LE (Windows strings) | `"malware" wide` |
| `ascii` | Match as ASCII (default) | `"test" ascii` |
| `fullword` | Only match whole words | `"cmd" fullword` |
| `wide ascii` | Match both encodings | `"evil" wide ascii` |

### Hex Wildcards

```
{ 4D 5A }           // Exact bytes
{ 4D ?? 5A }        // One wildcard byte
{ 4D ?A 5A }        // Low nibble wildcard
{ 4D A? 5A }        // High nibble wildcard
{ (4D|5A) 90 00 }   // Alternation
{ 4D [3-5] 5A }     // Jump: 3 to 5 bytes between
```

---

## Detection Coverage

### Malware Families
- **Ransomware:** WannaCry, Ryuk, LockBit, Generic encryption behavior
- **RATs:** AsyncRAT, njRAT (Bladabindi), Generic backdoor capabilities
- **Cryptominers:** XMRig, Generic Stratum miners, Browser cryptojackers
- **Web Shells:** China Chopper, Generic PHP/ASPX/JSP shells

### Techniques (MITRE ATT&CK)
| Technique | ID | Covered By |
|---|---|---|
| Data Encrypted for Impact | T1486 | ransomware.yar |
| Inhibit System Recovery | T1490 | ransomware.yar |
| Remote Access Software | T1219 | trojans.yar |
| Process Injection | T1055 | executables.yar |
| PowerShell | T1059.001 | powershell.yar |
| Resource Hijacking | T1496 | cryptominers.yar |
| Server Software Component: Web Shell | T1505.003 | webshells.yar |
| Software Packing | T1027.002 | packers.yar |
| Boot/Logon Autostart Execution | T1547 | persistence.yar |
| Scheduled Task/Job | T1053 | persistence.yar |
| WMI Event Subscription | T1546.003 | persistence.yar |
| AMSI Bypass | T1562.001 | powershell.yar |
| OS Credential Dumping | T1003 | powershell.yar |
| Exfiltration Over Alt Protocol | T1048 | data_theft.yar |
| Clipboard Data | T1115 | data_theft.yar |
| Debugger Evasion | T1622 | executables.yar |

---

## Malware Analysis Concepts

### Indicators of Compromise (IOCs)
IOCs are artifacts that indicate a system has been compromised. They come in several forms:
- **Hash-based:** MD5/SHA-256 of known malicious files (brittle — changes with compilation)
- **Network-based:** C2 IP addresses, domains, URL patterns
- **Host-based:** Registry keys, file paths, mutex names, process names
- **Behavioral:** API call sequences, string patterns, byte signatures (what YARA targets)

### Static vs. Behavioral Analysis
| Analysis Type | How | Pros | Cons |
|---|---|---|---|
| **Static** | Examine file without execution (strings, disassembly, YARA) | Safe, fast, no lab needed | Defeated by good obfuscation |
| **Dynamic/Behavioral** | Run in sandbox, observe behavior | Catches obfuscated malware | Sandboxes can be detected/evaded |
| **Hybrid** | Both static and dynamic | Best coverage | Most resource-intensive |

YARA enables **static** analysis at scale — a single rule can scan millions of files per hour.

### File Entropy
Shannon entropy measures randomness in data. It's critical for malware analysis:
- **< 4.0:** Plain text, source code
- **4.0–6.5:** Normal compiled executables
- **> 7.0:** Encrypted data, compressed sections, or **packed malware**

Packers compress the original executable and prepend a stub that decompresses at runtime.
This makes the packed sections appear as high-entropy blobs to static analysis — a strong
indicator that further investigation is warranted.

### Packing and Obfuscation
Malware authors use packers to evade signature-based detection:
- **UPX** (most common): Open-source packer, detectable by section names `UPX0`/`UPX1`
- **Themida/WinLicense**: Commercial protectors with VM-based obfuscation
- **Custom packers**: Written specifically for the malware, no signature

Detection: YARA rules can detect UPX by its magic bytes. High-entropy PE sections
combined with few import table entries often indicate custom packing.

---

## Contributing

### Adding New Rules

1. Create your rule in the appropriate category file
2. Follow the metadata template:
   ```yara
   rule Your_Rule_Name : tag1 tag2 {
       meta:
           author = "Your Name"
           description = "What it detects"
           severity = "high"  // critical/high/medium/low
           date = "YYYY-MM-DD"
           mitre_attack = "TXXXX - Technique Name"
           reference = "https://..."
       ...
   }
   ```
3. Validate with: `python -m yaraforge validate --rules ./your_rule.yar`
4. Test with sample data: `python -m yaraforge scan --target ./test_sample`
5. Submit a pull request

### Rule Quality Standards
- Minimum string length: 6 characters (avoid false positives)
- Conditions must be specific — avoid bare `any of them` for generic strings
- All rules must have complete meta sections
- Include comments explaining what each string pattern detects and why

---

## Sample Files

The `sample_files/` directory contains a generator for **synthetic** test files.
These are NOT functional malware — they contain indicator strings embedded in
noise data for the sole purpose of testing YARA rule accuracy.

```bash
# Generate test samples
python sample_files/generate_samples.py

# Scan them to verify detection
python -m yaraforge scan --target sample_files/generated/ --recursive
```

---

## Running Tests

```bash
# Run all tests
python -m pytest tests/ -v

# Run with coverage
python -m pytest tests/ --cov=yaraforge --cov-report=html

# Run a specific test module
python -m pytest tests/test_matcher.py -v
```

---

## License

MIT License — see [LICENSE](LICENSE).

---

## Author

**Edward Marez** | Cybersecurity Student, Digital Forensic Analysis  
GitHub: [@marez8505](https://github.com/marez8505)

> *"The difference between a good rule and a great rule is understanding why
> malware authors made the choices they did."*
