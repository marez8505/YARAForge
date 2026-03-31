# YARAForge Sample Files

This directory contains scripts and tools for generating **synthetic test samples**
used to validate YARAForge detection rules.

## ⚠️ Important Notice

All generated files are **synthetic research artifacts** created for testing YARA
rule accuracy. They are:

- **NOT functional malware** — they cannot execute or perform any malicious activity
- Created purely to contain indicator strings for rule testing
- Safe to scan with any antivirus product (though some AV may flag based on string content)

## Structure

```
sample_files/
├── generate_samples.py     # Sample file generator script
├── README.md               # This file
└── generated/              # Generated test files (created by the script)
    ├── fake_ransomware.bin  # Binary with ransomware indicator strings
    ├── fake_webshell.php    # PHP file with web shell patterns
    ├── fake_dropper.ps1     # PowerShell with download cradle indicators
    ├── fake_packed.bin      # Binary with UPX packer signatures
    ├── fake_miner_config.json # XMRig mining configuration
    ├── fake_rat.bin         # Binary with RAT API indicator strings
    └── clean_document.txt   # Clean file for false positive testing
```

## Generating Samples

```bash
# Generate all sample files
python sample_files/generate_samples.py

# Generate to a custom directory
python sample_files/generate_samples.py --output /tmp/test_samples/

# Scan the generated samples
python -m yaraforge scan --target sample_files/generated/ --recursive
```

## Expected Detections

| File | Expected Rules | Reason |
|------|---------------|--------|
| `fake_ransomware.bin` | `Ransomware_Generic_Encryption_Behavior`, `Ransomware_WannaCry` | Ransom note strings + crypto API indicators |
| `fake_webshell.php` | `Webshell_PHP_Generic`, `Webshell_PHP_China_Chopper` | PHP exec functions + `$_POST`/`$_GET` |
| `fake_dropper.ps1` | `PowerShell_Encoded_Command`, `PowerShell_Download_Cradle`, `PowerShell_AMSI_Bypass` | PowerShell evasion + download indicators |
| `fake_packed.bin` | `Packer_UPX` | UPX magic bytes and section names |
| `fake_miner_config.json` | `CryptoMiner_XMRig`, `CryptoMiner_Stratum_Protocol`, `Crypto_Mining_Config` | Stratum protocol + XMRig config keys |
| `fake_rat.bin` | `RAT_Generic_Backdoor`, `PE_Process_Injection` | API imports for keylogging, injection |
| `clean_document.txt` | _None_ | Should not trigger any rules |

## Adding Your Own Samples

If you have a real malware sample (from a sandbox or malware repository), you can:

1. Scan it: `python -m yaraforge scan --target sample.bin`
2. Generate a rule: `python -m yaraforge generate --sample sample.bin`
3. Validate the rule: `python -m yaraforge validate --rules new_rule.yar`

## Resources for Real Samples

- [MalwareBazaar](https://bazaar.abuse.ch/) — Free malware sample repository
- [VirusTotal](https://www.virustotal.com/) — File analysis platform
- [Any.run](https://app.any.run/) — Interactive malware sandbox
- [Hybrid Analysis](https://www.hybrid-analysis.com/) — Free malware analysis
