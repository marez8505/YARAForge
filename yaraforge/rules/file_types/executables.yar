/*
 * executables.yar — YARA rules for PE and ELF executable analysis
 *
 * Author: Edward Marez
 * Description: Detects suspicious characteristics in PE (Windows) and
 *              ELF (Linux) executables: anti-debug tricks, process injection
 *              APIs, suspicious imports, and abnormal PE structure.
 *
 * References:
 *   - MITRE ATT&CK T1055: Process Injection
 *   - MITRE ATT&CK T1622: Debugger Evasion
 */

rule PE_AntiDebug_Techniques : pe antidebug {
    meta:
        author = "Edward Marez"
        description = "Detects Windows PE files employing anti-debugging techniques to resist analysis"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1622 - Debugger Evasion"
        reference = "https://attack.mitre.org/techniques/T1622/"

    strings:
        // IsDebuggerPresent — simple debugger check
        $dbg1 = "IsDebuggerPresent" ascii
        // CheckRemoteDebuggerPresent
        $dbg2 = "CheckRemoteDebuggerPresent" ascii
        // NtQueryInformationProcess — used to detect kernel debuggers
        $dbg3 = "NtQueryInformationProcess" ascii
        // Timing attacks
        $dbg4 = "QueryPerformanceCounter" ascii
        $dbg5 = "GetTickCount" ascii
        // OutputDebugString — crashes certain debuggers
        $dbg6 = "OutputDebugString" ascii
        // SetUnhandledExceptionFilter — debugger detection via SEH
        $dbg7 = "SetUnhandledExceptionFilter" ascii
        // WaitForDebugEvent — not present in normal apps
        $dbg8 = "WaitForDebugEvent" ascii
        // ZwSetInformationThread — hides thread from debugger
        $dbg9 = "ZwSetInformationThread" ascii
        $dbg10 = "NtSetInformationThread" ascii

    condition:
        // MZ header + at least 3 anti-debug techniques
        uint16(0) == 0x5A4D and
        3 of ($dbg*)
}


rule PE_Process_Injection : pe injection {
    meta:
        author = "Edward Marez"
        description = "Detects PE files with process injection capabilities"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1055 - Process Injection"
        reference = "https://attack.mitre.org/techniques/T1055/"

    strings:
        // Classic DLL injection
        $inj1 = "VirtualAllocEx" ascii
        $inj2 = "WriteProcessMemory" ascii
        $inj3 = "CreateRemoteThread" ascii
        $inj4 = "OpenProcess" ascii

        // Process Hollowing (RunPE)
        $hollow1 = "NtUnmapViewOfSection" ascii
        $hollow2 = "ZwUnmapViewOfSection" ascii
        $hollow3 = "SetThreadContext" ascii
        $hollow4 = "ResumeThread" ascii
        $hollow5 = "SuspendThread" ascii

        // APC injection
        $apc1 = "QueueUserAPC" ascii
        $apc2 = "NtQueueApcThread" ascii

        // Atom bombing
        $atom1 = "GlobalAddAtom" ascii
        $atom2 = "NtSetContextThread" ascii

    condition:
        uint16(0) == 0x5A4D and (
            // DLL injection triad
            (all of ($inj1, $inj2, $inj3)) or
            // Process hollowing
            (any of ($hollow1, $hollow2) and $hollow3 and $hollow4) or
            // APC injection
            (any of ($apc*) and $inj4)
        )
}


rule PE_Suspicious_Imports : pe suspicious {
    meta:
        author = "Edward Marez"
        description = "Detects PE files with a combination of imports suggesting malware capabilities"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1106 - Native API"
        reference = "https://attack.mitre.org/techniques/T1106/"

    strings:
        // Credential access
        $cred1 = "SamOpenDatabase" ascii
        $cred2 = "LsaRetrievePrivateData" ascii
        $cred3 = "SamGetPrivateDomainInfo" ascii

        // Keylogging
        $hook1 = "SetWindowsHookEx" ascii
        $hook2 = "UnhookWindowsHookEx" ascii
        $hook3 = "CallNextHookEx" ascii

        // Network spying
        $net1 = "WinDivert" ascii
        $net2 = "pcap" nocase
        $net3 = "WSPStartup" ascii  // Winsock Layered Service Provider

        // Rootkit-like behavior
        $root1 = "ZwLoadDriver" ascii
        $root2 = "NtLoadDriver" ascii
        $root3 = "FltRegisterFilter" ascii

    condition:
        uint16(0) == 0x5A4D and (
            all of ($hook*) or
            2 of ($cred*) or
            any of ($root*) or
            ($net1 and any of ($net*))
        )
}


rule ELF_Suspicious_Capabilities : elf linux {
    meta:
        author = "Edward Marez"
        description = "Detects suspicious Linux ELF binaries with rootkit, backdoor, or exploitation characteristics"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1014 - Rootkit"
        reference = "https://attack.mitre.org/techniques/T1014/"

    strings:
        // ELF magic bytes
        $elf_magic = { 7F 45 4C 46 }

        // Suspicious syscall names and library imports
        $sys1 = "ptrace" ascii         // Anti-debug / process tracing
        $sys2 = "/proc/self/maps" ascii // Memory map enumeration
        $sys3 = "LD_PRELOAD" ascii      // Library injection technique
        $sys4 = "/proc/" ascii

        // Rootkit techniques
        $rk1 = "hide_process" nocase
        $rk2 = "hijack_syscall" nocase
        $rk3 = "sys_call_table" ascii
        $rk4 = "do_fork" ascii

        // Network backdoor
        $net1 = "bind" ascii
        $net2 = "listen" ascii
        $net3 = "accept" ascii
        $net4 = "execve" ascii

        // LD_PRELOAD injection strings
        $ldpreload = "/etc/ld.so.preload" ascii

    condition:
        $elf_magic at 0 and (
            any of ($rk*) or
            $ldpreload or
            ($sys3 and any of ($net*))
        )
}
