/*
 * shellcode.yar — YARA rules for shellcode detection
 *
 * Author: Edward Marez
 * Description: Detects shellcode patterns including NOP sleds, syscall stubs,
 *              GetPC techniques, and common shellcode encoders (Shikata Ga Nai,
 *              XOR-based). These patterns are common in exploit payloads and
 *              post-exploitation frameworks like Metasploit/Cobalt Strike.
 *
 * References:
 *   - MITRE ATT&CK T1059.005: Visual Basic
 *   - MITRE ATT&CK T1055: Process Injection
 */

rule Shellcode_NOP_Sled : shellcode exploit {
    meta:
        author = "Edward Marez"
        description = "Detects NOP sleds (0x90 sequences) commonly prepended to shellcode in exploits"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1203 - Exploitation for Client Execution"
        reference = "https://attack.mitre.org/techniques/T1203/"

    strings:
        // x86 NOP sled — sequence of 0x90 (NOP) instructions
        $nop_sled_16 = { 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 }
        // Alternative NOP equivalents used to bypass NOP detection
        $nop_alt1 = { EB 00 EB 00 EB 00 EB 00 EB 00 }  // jmp +0 (2-byte NOP)
        $nop_alt2 = { 40 48 40 48 40 48 40 48 }          // inc/dec eax pairs

    condition:
        any of them
}


rule Shellcode_GetPC_Techniques : shellcode exploit {
    meta:
        author = "Edward Marez"
        description = "Detects GetPC (get program counter) techniques used in position-independent shellcode"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1055 - Process Injection"
        reference = "https://attack.mitre.org/techniques/T1055/"

    strings:
        // Classic CALL/POP GetPC technique (fstenv method)
        $getpc_callpop = { E8 00 00 00 00 5? }   // CALL +5; POP reg
        // FSTENV method to get EIP
        $getpc_fstenv = { D9 EE D9 74 24 ?? 5? }
        // SEH-based GetPC
        $getpc_seh = { 33 DB 53 53 53 53 53 53 }

        // Windows API hash resolution shellcode (common in Metasploit)
        // mov eax, fs:[0x30] — PEB access
        $peb_access = { 64 A1 30 00 00 00 }
        // TEB access
        $teb_access = { 64 A1 00 00 00 00 }

        // Shikata Ga Nai decoder stub patterns
        $sgn_decoder = { FC E8 ?? 00 00 00 60 89 E5 31 D2 64 8B 52 30 }

        // x64 syscall stub
        $syscall_x64 = { 4C 8B D1 B8 ?? 00 00 00 0F 05 C3 }

    condition:
        any of ($getpc*) or
        $sgn_decoder or
        ($peb_access and $teb_access) or
        $syscall_x64
}


rule Shellcode_XOR_Encoder : shellcode obfuscation {
    meta:
        author = "Edward Marez"
        description = "Detects XOR-encoded shellcode — a simple but common technique to bypass signature detection"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1027 - Obfuscated Files or Information"
        reference = "https://attack.mitre.org/techniques/T1027/"

    strings:
        // XOR decoding loop patterns (x86)
        // mov ecx, <length>; xor [esi], <key>; inc esi; loop
        $xor_loop1 = { B9 ?? ?? ?? ?? 30 ?? FE C? E2 F? }
        // XOR with register key
        $xor_loop2 = { 31 ?? 83 C? 01 E2 F? }
        // XOR byte-by-byte with counter
        $xor_loop3 = { 30 04 0? 40 3D ?? ?? ?? ?? 7C F? }

        // Python XOR shellcode runner patterns (used in scripts)
        $xor_py = "xor_key" nocase
        $xor_exec = "ctypes.windll.kernel32.VirtualAlloc" ascii

    condition:
        any of ($xor_loop*) or
        ($xor_py and $xor_exec)
}


rule Shellcode_Metasploit_Patterns : shellcode framework {
    meta:
        author = "Edward Marez"
        description = "Detects patterns common to Metasploit-generated shellcode payloads"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1587.001 - Develop Capabilities: Malware"
        reference = "https://attack.mitre.org/techniques/T1587/001/"

    strings:
        // Metasploit reverse TCP payload stub
        $msf_reverse = { FC E8 82 00 00 00 60 89 E5 31 C0 64 8B 50 30 }

        // Metasploit x64 payload start
        $msf_x64 = { FC 48 83 E4 F0 E8 C0 00 00 00 41 51 41 50 52 51 }

        // Meterpreter stage patterns
        $meterp1 = "metsrv.dll" ascii
        $meterp2 = "METERPRETER" ascii
        $meterp3 = "stdapi" ascii

        // Cobalt Strike beacon patterns
        $cs_beacon1 = "ReflectiveLoader" ascii
        $cs_beacon2 = "beacon.dll" nocase
        $cs_beacon3 = { 4D 5A 41 52 55 48 89 E5 48 81 EC }  // CS reflective DLL header

        // Cobalt Strike sleep obfuscation
        $cs_sleep = "SleepMaskT" ascii

    condition:
        any of ($msf_reverse, $msf_x64) or
        2 of ($meterp*) or
        2 of ($cs_beacon*) or
        $cs_sleep
}
