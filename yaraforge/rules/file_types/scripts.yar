/*
 * scripts.yar — YARA rules for malicious script detection
 *
 * Author: Edward Marez
 * Description: Detects malicious JavaScript, VBScript, Batch, and Python
 *              scripts used for initial access, persistence, and lateral
 *              movement. Covers drive-by download scripts, stagers, and
 *              obfuscated script loaders.
 *
 * References:
 *   - MITRE ATT&CK T1059: Command and Scripting Interpreter
 */

rule Script_JavaScript_Obfuscated : script javascript {
    meta:
        author = "Edward Marez"
        description = "Detects heavily obfuscated JavaScript used in malware droppers and drive-by downloads"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1059.007 - JavaScript"
        reference = "https://attack.mitre.org/techniques/T1059/007/"

    strings:
        // Obfuscation techniques
        $eval = "eval(" ascii
        $unescape1 = "unescape(" ascii
        $unescape2 = "decodeURIComponent(" ascii
        $fromCharCode = "String.fromCharCode(" ascii

        // JScript WScript execution
        $wscript1 = "WScript.Shell" ascii
        $wscript2 = "new ActiveXObject" ascii
        $wscript3 = "Wscript.CreateObject" ascii

        // Download and execute pattern
        $adodb1 = "ADODB.Stream" nocase
        $adodb2 = "Scripting.FileSystemObject" nocase

        // Hex/char array obfuscation
        $hex_array = /\\x[0-9A-Fa-f]{2}(\\x[0-9A-Fa-f]{2}){15,}/

        // Long base64 strings (> 200 chars)
        $b64 = /[A-Za-z0-9+\/]{200,}={0,2}/

    condition:
        ($eval and any of ($wscript*)) or
        (any of ($unescape*) and any of ($adodb*)) or
        ($fromCharCode and $wscript1) or
        ($hex_array and $eval) or
        ($b64 and $eval and any of ($wscript*))
}


rule Script_VBScript_Dropper : script vbscript {
    meta:
        author = "Edward Marez"
        description = "Detects malicious VBScript droppers and downloaders"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1059.005 - Visual Basic"
        reference = "https://attack.mitre.org/techniques/T1059/005/"

    strings:
        // VBScript execution
        $vbs1 = "WScript.Shell" ascii
        $vbs2 = "Shell.Application" ascii
        $vbs3 = "CreateObject(" ascii

        // File/network operations
        $net1 = "MSXML2.XMLHTTP" nocase
        $net2 = "Microsoft.XMLHTTP" nocase
        $net3 = "WinHttp.WinHttpRequest" nocase
        $net4 = "URLDownloadToFile" nocase

        // Execution
        $exec1 = ".Run " ascii
        $exec2 = "ShellExecute" ascii
        $exec3 = "powershell" nocase

        // Anti-detection
        $anti1 = "vbCrLf" ascii
        $anti2 = "Chr(" ascii

    condition:
        any of ($vbs*) and
        any of ($net*) and
        any of ($exec*)
}


rule Script_Batch_Malicious : script batch windows {
    meta:
        author = "Edward Marez"
        description = "Detects malicious Windows batch scripts performing enumeration, persistence, or payload delivery"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1059.003 - Windows Command Shell"
        reference = "https://attack.mitre.org/techniques/T1059/003/"

    strings:
        // Batch persistence mechanisms
        $pers1 = "reg add" nocase
        $pers2 = "schtasks /create" nocase
        $pers3 = "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" nocase

        // Download methods from batch
        $dl1 = "certutil -decode" nocase
        $dl2 = "certutil -urlcache" nocase
        $dl3 = "bitsadmin /transfer" nocase
        $dl4 = "powershell -" nocase

        // Enumeration
        $enum1 = "net user" nocase
        $enum2 = "net localgroup" nocase
        $enum3 = "systeminfo" nocase
        $enum4 = "ipconfig /all" nocase
        $enum5 = "tasklist" nocase

        // Lateral movement
        $lat1 = "net use" nocase
        $lat2 = "wmic /node:" nocase
        $lat3 = "psexec" nocase

    condition:
        (any of ($dl*) and any of ($pers*)) or
        (any of ($dl*) and 3 of ($enum*)) or
        (any of ($lat*) and any of ($pers*))
}
