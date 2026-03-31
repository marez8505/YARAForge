/*
 * persistence.yar — YARA rules for persistence mechanism detection
 *
 * Author: Edward Marez
 * Description: Detects common persistence mechanisms used by malware:
 *              Registry Run keys, scheduled tasks, services, startup folders,
 *              WMI event subscriptions, and DLL hijacking setup.
 *
 * References:
 *   - MITRE ATT&CK T1547: Boot or Logon Autostart Execution
 *   - MITRE ATT&CK T1053: Scheduled Task/Job
 */

rule Persistence_Registry_Run_Keys : persistence {
    meta:
        author = "Edward Marez"
        description = "Detects use of Windows Registry Run keys for persistence"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1547.001 - Boot or Logon Autostart Execution: Registry Run Keys"
        reference = "https://attack.mitre.org/techniques/T1547/001/"

    strings:
        // Common Run key paths
        $run1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" nocase
        $run2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce" nocase
        $run3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx" nocase
        $run4 = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" nocase
        $run5 = "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" nocase
        $run6 = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" nocase

        // Registry API calls
        $api1 = "RegSetValueEx" ascii
        $api2 = "RegOpenKeyEx" ascii
        $api3 = "RegCreateKeyEx" ascii

    condition:
        any of ($run*) and any of ($api*)
}


rule Persistence_Scheduled_Task : persistence {
    meta:
        author = "Edward Marez"
        description = "Detects scheduled task creation for persistence"
        severity = "medium"
        date = "2026-03-31"
        mitre_attack = "T1053.005 - Scheduled Task/Job: Scheduled Task"
        reference = "https://attack.mitre.org/techniques/T1053/005/"

    strings:
        // schtasks command-line utility
        $schtask1 = "schtasks /create" nocase
        $schtask2 = "schtasks.exe /create" nocase
        $schtask3 = "/sc ONLOGON" nocase
        $schtask4 = "/sc ONSTARTUP" nocase
        $schtask5 = "/sc ONSTART" nocase

        // Task Scheduler COM interface (programmatic creation)
        $com1 = "TaskScheduler" ascii
        $com2 = "ITaskScheduler" ascii
        $com3 = "Schedule.Service" ascii
        $com4 = "IRegisteredTask" ascii

        // PowerShell task creation
        $ps1 = "New-ScheduledTask" nocase
        $ps2 = "Register-ScheduledTask" nocase
        $ps3 = "New-ScheduledTaskAction" nocase

    condition:
        2 of ($schtask*) or
        2 of ($com*) or
        2 of ($ps*)
}


rule Persistence_WMI_Event_Subscription : persistence wmi {
    meta:
        author = "Edward Marez"
        description = "Detects WMI event subscription persistence — a stealthy, file-less persistence technique"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1546.003 - Event Triggered Execution: Windows Management Instrumentation Event Subscription"
        reference = "https://attack.mitre.org/techniques/T1546/003/"

    strings:
        // WMI event filter/consumer classes
        $wmi1 = "__EventFilter" ascii
        $wmi2 = "__EventConsumer" ascii
        $wmi3 = "__FilterToConsumerBinding" ascii
        $wmi4 = "CommandLineEventConsumer" ascii
        $wmi5 = "ActiveScriptEventConsumer" ascii

        // WMI subscription queries
        $query1 = "SELECT * FROM __InstanceCreationEvent" nocase
        $query2 = "SELECT * FROM __TimerEvent" nocase
        $query3 = "Win32_LocalTime" ascii

        // PowerShell WMI persistence
        $ps1 = "Set-WMIInstance" nocase
        $ps2 = "New-Object System.Management.ManagementClass" ascii

    condition:
        (2 of ($wmi*) and any of ($query*)) or
        ($ps1 and any of ($wmi*)) or
        3 of ($wmi*)
}


rule Persistence_Service_Installation : persistence {
    meta:
        author = "Edward Marez"
        description = "Detects malware installing itself as a Windows service for persistence"
        severity = "high"
        date = "2026-03-31"
        mitre_attack = "T1543.003 - Create or Modify System Process: Windows Service"
        reference = "https://attack.mitre.org/techniques/T1543/003/"

    strings:
        // Service creation API
        $api1 = "CreateService" ascii
        $api2 = "OpenSCManager" ascii
        $api3 = "ChangeServiceConfig" ascii

        // sc.exe command-line usage
        $sc1 = "sc create" nocase
        $sc2 = "sc config" nocase
        $sc3 = "sc start" nocase
        $sc4 = "binpath=" nocase

        // Service registry path
        $reg1 = "SYSTEM\\CurrentControlSet\\Services\\" nocase
        $reg2 = "\\ImagePath" ascii

    condition:
        (any of ($api*) and any of ($reg*)) or
        (any of ($sc*) and any of ($reg*)) or
        (2 of ($api*) and any of ($sc*))
}
