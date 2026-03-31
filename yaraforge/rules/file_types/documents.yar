/*
 * documents.yar — YARA rules for malicious document detection
 *
 * Author: Edward Marez
 * Description: Detects malicious Office documents (Word/Excel/PowerPoint)
 *              and PDFs exploiting macros, OLE objects, embedded scripts,
 *              and known CVE vulnerabilities.
 *
 * References:
 *   - MITRE ATT&CK T1566.001: Phishing: Spearphishing Attachment
 *   - MITRE ATT&CK T1204.002: User Execution: Malicious File
 */

rule Doc_Malicious_VBA_Macro : document macro office {
    meta:
        author = "Edward Marez"
        description = "Detects Office documents with potentially malicious VBA macros"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1566.001 - Phishing: Spearphishing Attachment"
        reference = "https://attack.mitre.org/techniques/T1566/001/"

    strings:
        // OLE2 compound document header (DOC/XLS/PPT)
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }

        // VBA macro storage stream name
        $vba_stream = "_VBA_PROJECT" ascii
        $macros = "VBA" ascii

        // Dangerous VBA functions used by maldocs
        $vba1 = "Shell(" nocase
        $vba2 = "WScript.Shell" nocase
        $vba3 = "CreateObject(" nocase
        $vba4 = "AutoOpen" nocase
        $vba5 = "Document_Open" nocase
        $vba6 = "Auto_Open" nocase
        $vba7 = "Workbook_Open" nocase

        // VBA downloading malware
        $dl1 = "URLDownloadToFile" nocase
        $dl2 = "MSXML2.XMLHTTP" nocase
        $dl3 = "WinHttp.WinHttpRequest" nocase
        $dl4 = "Scripting.FileSystemObject" nocase

        // Powershell invocation from VBA
        $ps1 = "powershell" nocase
        $ps2 = "-enc " nocase
        $ps3 = "-ExecutionPolicy" nocase

    condition:
        $ole_header at 0 and
        any of ($vba_stream, $macros) and
        any of ($vba4, $vba5, $vba6, $vba7) and
        (any of ($dl*) or any of ($ps*) or 2 of ($vba*))
}


rule Doc_OOXML_Macro_Enabled : document macro {
    meta:
        author = "Edward Marez"
        description = "Detects macro-enabled OOXML documents (.xlsm, .docm, .pptm)"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1566.001 - Phishing: Spearphishing Attachment"
        reference = "https://attack.mitre.org/techniques/T1566/001/"

    strings:
        // ZIP/OOXML header
        $zip_header = { 50 4B 03 04 }

        // Macro-enabled content types in OOXML
        $macro_ct1 = "application/vnd.ms-excel.sheet.macroEnabled" ascii
        $macro_ct2 = "application/vnd.ms-word.document.macroEnabled" ascii
        $macro_ct3 = "application/vnd.ms-powerpoint.presentation.macroEnabled" ascii
        $vbaproject = "vbaProject.bin" ascii

        // Auto-execution relationships
        $autorun1 = "xl/macrosheets/" ascii
        $autorun2 = "word/vbaProject.bin" ascii

    condition:
        $zip_header at 0 and
        ($vbaproject or any of ($macro_ct*)) and
        any of ($autorun*)
}


rule Doc_PDF_JavaScript_Exploit : document pdf exploit {
    meta:
        author = "Edward Marez"
        description = "Detects malicious PDFs with embedded JavaScript, suspicious actions, and exploit patterns"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1204.002 - User Execution: Malicious File"
        reference = "https://attack.mitre.org/techniques/T1204/002/"

    strings:
        // PDF magic
        $pdf = "%PDF-"

        // PDF JavaScript execution
        $js1 = "/JavaScript" ascii
        $js2 = "/JS " ascii
        $js3 = "app.openDoc" nocase
        $js4 = "util.printf" nocase
        $js5 = "this.exportDataObject" nocase

        // PDF action triggers
        $action1 = "/OpenAction" ascii
        $action2 = "/AA " ascii      // Additional Actions
        $action3 = "/Launch" ascii

        // Obfuscated PDF strings
        $obf1 = "/Encrypt" ascii
        $obf2 = "eval(" ascii
        $obf3 = "unescape(" ascii
        $obf4 = "String.fromCharCode" ascii

        // Shell execution via PDF
        $shell1 = "cmd.exe" nocase
        $shell2 = "powershell" nocase
        $shell3 = "/WinExec" ascii

        // CVE patterns
        $cve1 = "Collab.collectEmailInfo" ascii   // CVE-2007-5659
        $cve2 = "util.printf" ascii                // CVE-2008-2992

    condition:
        $pdf at 0 and (
            (any of ($js*) and any of ($action*)) or
            any of ($cve*) or
            (any of ($js*) and any of ($shell*)) or
            (any of ($action*) and any of ($obf*))
        )
}
