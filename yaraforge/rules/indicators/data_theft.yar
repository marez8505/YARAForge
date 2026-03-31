/*
 * data_theft.yar — YARA rules for data exfiltration indicators
 *
 * Author: Edward Marez
 * Description: Detects data exfiltration techniques including FTP/HTTP
 *              exfil, DNS tunneling indicators, clipboard stealing,
 *              and screenshot/keylog data collection patterns.
 *
 * References:
 *   - MITRE ATT&CK T1041: Exfiltration Over C2 Channel
 *   - MITRE ATT&CK T1048: Exfiltration Over Alternative Protocol
 */

rule DataTheft_FTP_Exfiltration : exfiltration ftp {
    meta:
        author = "Edward Marez"
        description = "Detects data exfiltration via FTP protocols"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1048.003 - Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol"
        reference = "https://attack.mitre.org/techniques/T1048/003/"

    strings:
        // FTP commands used in exfiltration scripts
        $ftp1 = "ftp -s:" nocase
        $ftp2 = "ftp -n" nocase
        $ftp3 = "open ftp" nocase

        // FTP commands embedded in scripts
        $ftp_cmd1 = "STOR " ascii   // Upload command
        $ftp_cmd2 = "USER " ascii
        $ftp_cmd3 = "PASS " ascii
        $ftp_cmd4 = "CWD " ascii

        // FTP .NET classes
        $ftp_net1 = "FtpWebRequest" ascii
        $ftp_net2 = "WebRequestMethods.Ftp" ascii
        $ftp_net3 = "UploadFile" ascii

        // Sensitive file extensions being exfiltrated
        $exfil_ext1 = ".kdbx" nocase   // KeePass database
        $exfil_ext2 = ".pfx" nocase    // Certificate + private key
        $exfil_ext3 = "wallet.dat" nocase  // Cryptocurrency wallet

    condition:
        (any of ($ftp*) and any of ($ftp_cmd*)) or
        (any of ($ftp_net*) and any of ($exfil_ext*)) or
        2 of ($ftp_net*)
}


rule DataTheft_DNS_Tunneling : exfiltration dns {
    meta:
        author = "Edward Marez"
        description = "Detects DNS tunneling tools and indicators used for covert data exfiltration"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1048.001 - Exfiltration Over Alternative Protocol: Exfiltration Over DNS"
        reference = "https://attack.mitre.org/techniques/T1048/001/"

    strings:
        // DNS tunneling tools
        $dnstun1 = "dnscat" nocase
        $dnstun2 = "iodine" ascii
        $dnstun3 = "dns2tcp" nocase
        $dnstun4 = "DNSExfiltrator" ascii

        // DNS TXT record exfil patterns
        $txt1 = "TXT" ascii
        $txt2 = "DnsQuery" ascii
        $txt3 = "DNS_TYPE_TEXT" ascii

        // Base64-encoded subdomains (long encoded strings in DNS queries)
        $b64_dns = /[A-Za-z0-9+\/]{40,}\.[a-z]{2,10}\.[a-z]{2,6}/

        // Python DNS exfil patterns
        $py_dns1 = "dns.resolver" ascii
        $py_dns2 = "dns.query" ascii
        $py_dns3 = "DnsResolver" ascii

    condition:
        any of ($dnstun*) or
        (any of ($txt*) and any of ($py_dns*)) or
        $b64_dns
}


rule DataTheft_Clipboard_Stealer : exfiltration credential {
    meta:
        author = "Edward Marez"
        description = "Detects clipboard monitoring and stealing behavior — used to capture copied passwords and crypto keys"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1115 - Clipboard Data"
        reference = "https://attack.mitre.org/techniques/T1115/"

    strings:
        // Windows clipboard APIs
        $clip1 = "OpenClipboard" ascii
        $clip2 = "GetClipboardData" ascii
        $clip3 = "EmptyClipboard" ascii
        $clip4 = "SetClipboardData" ascii  // Clipboard hijacking for crypto addresses

        // PowerShell clipboard access
        $ps_clip1 = "Get-Clipboard" nocase
        $ps_clip2 = "Set-Clipboard" nocase
        $ps_clip3 = "GetText()" ascii

        // Clipboard monitoring loop
        $monitor1 = "AddClipboardFormatListener" ascii
        $monitor2 = "WM_CLIPBOARDUPDATE" ascii

    condition:
        (all of ($clip1, $clip2) or $monitor1 or $monitor2) and
        not all of ($clip3, $clip4)  // Distinguish stealers from legitimate apps
}


rule DataTheft_Email_Harvesting : exfiltration email {
    meta:
        author = "Edward Marez"
        description = "Detects malware harvesting email addresses, credentials, and sending stolen data via SMTP"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1041 - Exfiltration Over C2 Channel"
        reference = "https://attack.mitre.org/techniques/T1041/"

    strings:
        // SMTP exfiltration
        $smtp1 = "SmtpClient" ascii
        $smtp2 = "smtp.gmail.com" nocase
        $smtp3 = "smtp.mail.yahoo.com" nocase
        $smtp4 = "MailMessage" ascii
        $smtp5 = "smtp.Send(" ascii

        // Email credential patterns
        $cred1 = "smtp_user" nocase
        $cred2 = "smtp_pass" nocase
        $cred3 = "mail_password" nocase

        // Email body building with stolen data
        $body1 = "Subject: Stolen" nocase
        $body2 = "Username:" ascii
        $body3 = "Password:" ascii
        $body4 = "IP Address:" ascii

    condition:
        (any of ($smtp*) and any of ($cred*)) or
        (any of ($smtp*) and 2 of ($body*))
}
