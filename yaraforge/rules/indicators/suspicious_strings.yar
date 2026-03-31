/*
 * suspicious_strings.yar — YARA rules for suspicious string indicators
 *
 * Author: Edward Marez
 * Description: Detects common IOC strings found in malware binaries and
 *              scripts: C2 infrastructure indicators, credential harvesters,
 *              anti-analysis strings, and malware family markers.
 *
 * References:
 *   - MITRE ATT&CK T1071: Application Layer Protocol
 */

rule Indicator_Suspicious_Network_Strings : indicator network {
    meta:
        author = "Edward Marez"
        description = "Detects suspicious network-related strings common in malware C2 communications"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1071.001 - Application Layer Protocol: Web Protocols"
        reference = "https://attack.mitre.org/techniques/T1071/001/"

    strings:
        // Tor .onion domains (C2 hidden services)
        $onion = /[a-z2-7]{16,56}\.onion/ nocase

        // Pastebin and similar sites used for C2 staging
        $paste1 = "pastebin.com/raw/" nocase
        $paste2 = "hastebin.com/" nocase
        $paste3 = "ghostbin.com/" nocase
        $paste4 = "paste.ee/" nocase

        // Dynamic DNS providers used by malware
        $dyndns1 = ".dyndns.org" nocase
        $dyndns2 = ".no-ip.com" nocase
        $dyndns3 = ".ddns.net" nocase
        $dyndns4 = ".hopto.org" nocase
        $dyndns5 = ".serveirc.com" nocase
        $dyndns6 = ".zapto.org" nocase
        $dyndns7 = ".myftp.org" nocase

        // Raw IP:port format (often C2)
        $raw_ip = /\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}:\d{4,5}\b/

    condition:
        $onion or
        any of ($paste*) or
        2 of ($dyndns*) or
        $raw_ip
}


rule Indicator_AntiAnalysis_Strings : indicator evasion {
    meta:
        author = "Edward Marez"
        description = "Detects strings common in malware attempting to detect/evade analysis environments"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1497 - Virtualization/Sandbox Evasion"
        reference = "https://attack.mitre.org/techniques/T1497/"

    strings:
        // Sandbox detection strings
        $sandbox1 = "SbieDll.dll" ascii    // Sandboxie
        $sandbox2 = "SbieCtrl.exe" ascii
        $sandbox3 = "VBoxService.exe" ascii // VirtualBox
        $sandbox4 = "VBoxGuest.sys" ascii
        $sandbox5 = "vmtoolsd.exe" ascii    // VMware Tools
        $sandbox6 = "vmwaretray.exe" ascii
        $sandbox7 = "vmsrvc.exe" ascii
        $sandbox8 = "vmusrvc.exe" ascii
        $sandbox9 = "wireshark.exe" nocase  // Network analysis tools
        $sandbox10 = "procmon.exe" nocase
        $sandbox11 = "procexp.exe" nocase
        $sandbox12 = "x32dbg.exe" nocase
        $sandbox13 = "x64dbg.exe" nocase
        $sandbox14 = "ollydbg.exe" nocase

        // Registry keys checked for VM detection
        $vm_reg1 = "HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0" nocase
        $vm_reg2 = "SOFTWARE\\Oracle\\VirtualBox Guest Additions" nocase
        $vm_reg3 = "SOFTWARE\\VMware, Inc.\\VMware Tools" nocase

        // CPUID-based VM detection (checks vendor string)
        $cpuid1 = "VMwareVMware" ascii
        $cpuid2 = "KVMKVMKVM" ascii
        $cpuid3 = "VBoxVBoxVBox" ascii

    condition:
        3 of ($sandbox*) or
        any of ($vm_reg*) or
        any of ($cpuid*)
}


rule Indicator_Credential_Strings : indicator credential {
    meta:
        author = "Edward Marez"
        description = "Detects strings associated with credential theft and access to credential stores"
        severity = "critical"
        date = "2026-03-31"
        mitre_attack = "T1555 - Credentials from Password Stores"
        reference = "https://attack.mitre.org/techniques/T1555/"

    strings:
        // DPAPI credential access
        $dpapi1 = "CryptUnprotectData" ascii
        $dpapi2 = "CryptProtectData" ascii

        // Browser credential database paths
        $browser1 = "\\Login Data" ascii      // Chrome password database
        $browser2 = "logins.json" ascii        // Firefox
        $browser3 = "\\Web Data" ascii
        $browser4 = "signons.sqlite" ascii     // Old Firefox

        // Credential manager access
        $cred1 = "CredRead" ascii
        $cred2 = "CredEnumerate" ascii
        $cred3 = "CredWrite" ascii

        // Windows Security Account Manager
        $sam1 = "\\System32\\config\\SAM" nocase
        $sam2 = "\\System32\\config\\SECURITY" nocase
        $sam3 = "\\System32\\config\\SYSTEM" nocase

    condition:
        (any of ($dpapi*) and any of ($browser*)) or
        2 of ($cred*) or
        (2 of ($sam*) and any of ($dpapi*))
}
