/*
 * packers.yar — YARA rules for packer and obfuscation detection
 *
 * Author: Edward Marez
 * Description: Detects known binary packers (UPX, MPRESS, Themida, etc.)
 *              and custom packing techniques used to evade static analysis.
 *
 * References:
 *   - MITRE ATT&CK T1027: Obfuscated Files or Information
 *   - MITRE ATT&CK T1045: Software Packing (archived)
 */

rule Packer_UPX : packer obfuscation {
    meta:
        author = "Edward Marez"
        description = "Detects UPX-packed executables — most common packer used by malware authors"
        severity = "low"
        date = "2026-03-31"
        mitre_attack = "T1027.002 - Software Packing"
        reference = "https://attack.mitre.org/techniques/T1027/002/"

    strings:
        // UPX magic bytes and section names
        $upx_magic = { 55 50 58 21 }   // "UPX!"
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX2" ascii
        $upx_str = "UPX!" ascii

        // UPX version strings
        $upx_ver1 = "UPX " ascii
        $upx_ver2 = "$Info: This file is packed with the UPX executable packer" ascii

        // UPX stub signature (x86)
        $upx_stub = { 60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ?? 57 EB 0B }

        // UPX stub signature (x64)
        $upx_stub64 = { 53 51 52 56 57 55 41 54 41 55 41 56 41 57 }

    condition:
        ($upx_magic or $upx_str or any of ($upx0, $upx1, $upx2)) or
        $upx_ver2 or
        any of ($upx_stub, $upx_stub64)
}


rule Packer_MPRESS : packer obfuscation {
    meta:
        author = "Edward Marez"
        description = "Detects MPRESS-packed executables"
        severity = "low"
        date = "2026-03-31"
        mitre_attack = "T1027.002 - Software Packing"
        reference = "https://attack.mitre.org/techniques/T1027/002/"

    strings:
        $mpress = ".MPRESS1" ascii
        $mpress2 = ".MPRESS2" ascii
        $mpress_sig = { 4D 50 52 45 53 53 }   // "MPRESS"

    condition:
        any of them
}


rule Packer_Themida : packer obfuscation {
    meta:
        author = "Edward Marez"
        description = "Detects Themida/WinLicense-protected executables — commercial protector widely used by malware"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1027.002 - Software Packing"
        reference = "https://attack.mitre.org/techniques/T1027/002/"

    strings:
        $themida1 = ".themida" nocase
        $themida2 = "Themida" ascii
        $themida3 = "WinLicense" ascii
        $themida4 = ".winlice" nocase

        // Themida section size patterns (section with all X permissions)
        $winlicense_str = "This program cannot be run in DOS mode" ascii

    condition:
        any of ($themida*) or $winlicense_str
}


rule Packer_Generic_PE_Sections : packer obfuscation {
    meta:
        author = "Edward Marez"
        description = "Detects PE files with anomalous section names indicative of custom packers"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1027.002 - Software Packing"
        reference = "https://attack.mitre.org/techniques/T1027/002/"

    strings:
        // Unusual PE section names used by custom packers
        $section1 = ".packed" ascii
        $section2 = ".crypted" ascii
        $section3 = ".protect" ascii
        $section4 = ".vmp0" ascii    // VMProtect
        $section5 = ".vmp1" ascii
        $section6 = ".enigma1" ascii  // Enigma Protector
        $section7 = ".enigma2" ascii
        $section8 = ".nsp0" ascii    // NsPack
        $section9 = ".nsp1" ascii
        $section10 = ".aspack" ascii  // ASPack

        // PE file marker
        $pe = { 4D 5A }   // "MZ"

    condition:
        $pe at 0 and
        any of ($section*)
}
