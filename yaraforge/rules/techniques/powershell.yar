/*
 * powershell.yar — YARA rules for malicious PowerShell detection
 *
 * Author: Edward Marez
 * Description: Detects malicious PowerShell usage including download cradles,
 *              encoded command execution, AMSI bypass techniques, and LOLBins
 *              (Living Off the Land Binaries) abuse patterns.
 *
 * References:
 *   - MITRE ATT&CK T1059.001: Command and Scripting Interpreter: PowerShell
 *   - MITRE ATT&CK T1027.010: Obfuscated Files: Command Obfuscation
 */

rule PowerShell_Encoded_Command : powershell obfuscation {
    meta:
        author = "Edward Marez"
        description = "Detects base64-encoded PowerShell command execution — common evasion technique"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1059.001 - PowerShell"
        reference = "https://attack.mitre.org/techniques/T1059/001/"

    strings:
        // PowerShell encoded command flags
        $enc1 = " -EncodedCommand " nocase
        $enc2 = " -EnC " nocase
        $enc3 = " -ec " nocase
        $enc4 = " -en " nocase

        // PowerShell execution policy bypass (used before malicious code)
        $bypass1 = "-ExecutionPolicy Bypass" nocase
        $bypass2 = "-ExecutionPolicy bypass" nocase
        $bypass3 = "-ep bypass" nocase
        $bypass4 = "Set-ExecutionPolicy Bypass" nocase
        $bypass5 = "Unrestricted" nocase

        // PowerShell hiding techniques
        $hide1 = "-WindowStyle Hidden" nocase
        $hide2 = "-W hidden" nocase
        $hide3 = "-NonInteractive" nocase

        // powershell invocation paths
        $invoke1 = "powershell.exe" nocase
        $invoke2 = "powershell -" nocase

    condition:
        any of ($enc*) and any of ($bypass*) and any of ($hide*)
}


rule PowerShell_Download_Cradle : powershell download {
    meta:
        author = "Edward Marez"
        description = "Detects PowerShell download cradles — used to pull and execute payloads from remote hosts"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1059.001 - PowerShell"
        reference = "https://attack.mitre.org/techniques/T1059/001/"

    strings:
        // WebClient download methods
        $dl1 = "Net.WebClient" ascii
        $dl2 = "DownloadString(" ascii
        $dl3 = "DownloadFile(" ascii
        $dl4 = "DownloadData(" ascii

        // Invoke-Expression execution
        $iex1 = "Invoke-Expression" nocase
        $iex2 = "IEX(" nocase
        $iex3 = "IEX " nocase

        // BITSAdmin download cradle
        $bits1 = "Start-BitsTransfer" nocase
        $bits2 = "bitsadmin /transfer" nocase

        // WebRequest download cradle
        $wr1 = "Invoke-WebRequest" nocase
        $wr2 = "wget " nocase
        $wr3 = "curl " nocase

        // HTTP/HTTPS in the download context
        $http1 = "http://" nocase
        $http2 = "https://" nocase

    condition:
        (any of ($dl*) and any of ($iex*)) or
        (any of ($wr*) and any of ($iex*)) or
        (any of ($bits*) and any of ($http*))
}


rule PowerShell_AMSI_Bypass : powershell evasion {
    meta:
        author = "Edward Marez"
        description = "Detects AMSI (Antimalware Scan Interface) bypass techniques in PowerShell"
        severity = "critical"
        date = "2026-03-31"
        mitre_attack = "T1562.001 - Impair Defenses: Disable or Modify Tools"
        reference = "https://attack.mitre.org/techniques/T1562/001/"

    strings:
        // Direct AMSI bypass via reflection
        $amsi1 = "amsiInitFailed" nocase
        $amsi2 = "AmsiScanBuffer" nocase
        $amsi3 = "amsi.dll" nocase
        $amsi4 = "AmsiInitialize" nocase

        // Setting amsiInitFailed to true (common bypass)
        $amsi_bypass1 = "[Runtime.InteropServices.Marshal]::WriteInt32" ascii
        $amsi_bypass2 = "GetField('amsiInitFailed'" nocase
        $amsi_bypass3 = "GetProcAddress" ascii

        // PS Reflection-based bypass
        $reflect1 = "[System.Reflection.Assembly]::Load" ascii
        $reflect2 = "GetDelegateForFunctionPointer" ascii

    condition:
        2 of ($amsi*) or
        (any of ($amsi*) and any of ($amsi_bypass*)) or
        (any of ($amsi*) and any of ($reflect*))
}


rule PowerShell_Credential_Theft : powershell credential {
    meta:
        author = "Edward Marez"
        description = "Detects PowerShell scripts targeting credential stores and LSASS memory"
        severity = "critical"
        date = "2026-03-31"
        mitre_attack = "T1003.001 - OS Credential Dumping: LSASS Memory"
        reference = "https://attack.mitre.org/techniques/T1003/001/"

    strings:
        // Mimikatz-style commands via PowerShell
        $mimi1 = "Invoke-Mimikatz" nocase
        $mimi2 = "sekurlsa::logonpasswords" nocase
        $mimi3 = "lsadump::sam" nocase
        $mimi4 = "privilege::debug" nocase
        $mimi5 = "sekurlsa::wdigest" nocase

        // PowerSploit credential modules
        $ps1 = "Get-GPPPassword" nocase
        $ps2 = "Invoke-NinjaCopy" nocase
        $ps3 = "Get-Credential" ascii

        // LSASS dump via PowerShell
        $lsass1 = "lsass.exe" nocase
        $lsass2 = "MiniDumpWriteDump" ascii
        $lsass3 = "procdump" nocase

        // SAM database access
        $sam1 = "HKLM:\\SAM" nocase
        $sam2 = "\\System32\\config\\SAM" nocase

    condition:
        any of ($mimi*) or
        (any of ($ps*) and any of ($lsass*)) or
        (any of ($lsass*) and any of ($sam*))
}
