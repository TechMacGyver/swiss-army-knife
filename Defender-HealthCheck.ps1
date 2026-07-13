# Microsoft Defender Health Check
# Run PowerShell as Administrator for best results

$LogPath = "$env:USERPROFILE\Desktop\Defender-HealthCheck-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"

Start-Transcript -Path $LogPath -Force

Write-Host "`n=== Microsoft Defender Computer Status ===" -ForegroundColor Cyan

$mpStatus = Get-MpComputerStatus

$mpStatus |
Select-Object `
    AMRunningMode,
    AMServiceEnabled,
    AntivirusEnabled,
    AntispywareEnabled,
    RealTimeProtectionEnabled,
    BehaviorMonitorEnabled,
    IoavProtectionEnabled,
    OnAccessProtectionEnabled,
    NISEnabled,
    IsTamperProtected,
    DefenderSignaturesOutOfDate,
    AntivirusSignatureAge,
    AntivirusSignatureLastUpdated,
    AntivirusSignatureVersion,
    AntispywareSignatureAge,
    AntispywareSignatureLastUpdated,
    AntispywareSignatureVersion,
    NISSignatureAge,
    NISSignatureLastUpdated,
    NISSignatureVersion,
    AMEngineVersion,
    AMProductVersion,
    AMServiceVersion,
    QuickScanAge,
    QuickScanStartTime,
    QuickScanEndTime,
    FullScanAge,
    FullScanStartTime,
    FullScanEndTime,
    QuickScanOverdue,
    FullScanOverdue,
    RebootRequired,
    InitializationProgress


Write-Host "`n=== Signature Freshness ===" -ForegroundColor Cyan

[PSCustomObject]@{
    AntivirusSignatureVersion       = $mpStatus.AntivirusSignatureVersion
    AntivirusSignatureLastUpdated   = $mpStatus.AntivirusSignatureLastUpdated
    AntivirusSignatureAgeDays       = $mpStatus.AntivirusSignatureAge
    AntispywareSignatureVersion     = $mpStatus.AntispywareSignatureVersion
    AntispywareSignatureLastUpdated = $mpStatus.AntispywareSignatureLastUpdated
    AntispywareSignatureAgeDays     = $mpStatus.AntispywareSignatureAge
    NISSignatureVersion             = $mpStatus.NISSignatureVersion
    NISSignatureLastUpdated         = $mpStatus.NISSignatureLastUpdated
    NISSignatureAgeDays             = $mpStatus.NISSignatureAge
    DefenderSignaturesOutOfDate     = $mpStatus.DefenderSignaturesOutOfDate
}


Write-Host "`n=== Last Scan Information ===" -ForegroundColor Cyan

[PSCustomObject]@{
    LastQuickScanStartTime = $mpStatus.QuickScanStartTime
    LastQuickScanEndTime   = $mpStatus.QuickScanEndTime
    QuickScanAgeDays       = $mpStatus.QuickScanAge
    QuickScanOverdue       = $mpStatus.QuickScanOverdue
    LastFullScanStartTime  = $mpStatus.FullScanStartTime
    LastFullScanEndTime    = $mpStatus.FullScanEndTime
    FullScanAgeDays        = $mpStatus.FullScanAge
    FullScanOverdue        = $mpStatus.FullScanOverdue
}


Write-Host "`n=== Registered Antivirus Products in Windows Security Center ===" -ForegroundColor Cyan

Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue |
Select-Object displayName, productState, pathToSignedProductExe, pathToSignedReportingExe


Write-Host "`n=== Defender Services ===" -ForegroundColor Cyan

Get-Service WinDefend, WdNisSvc, SecurityHealthService, Sense -ErrorAction SilentlyContinue |
Select-Object Name, DisplayName, Status, StartType


Write-Host "`n=== Defender Preferences: Core Protection Settings ===" -ForegroundColor Cyan

$pref = Get-MpPreference

$pref |
Select-Object `
    DisableRealtimeMonitoring,
    DisableBehaviorMonitoring,
    DisableIOAVProtection,
    DisableIntrusionPreventionSystem,
    DisableScriptScanning,
    DisableArchiveScanning,
    DisableEmailScanning,
    DisableRemovableDriveScanning,
    DisableScanningMappedNetworkDrivesForFullScan,
    DisableScanningNetworkFiles,
    DisableBlockAtFirstSeen,
    MAPSReporting,
    SubmitSamplesConsent,
    PUAProtection,
    CloudBlockLevel,
    CloudExtendedTimeout,
    EnableControlledFolderAccess,
    AttackSurfaceReductionOnlyExclusions


Write-Host "`n=== Defender Exclusions: Review Carefully ===" -ForegroundColor Cyan

[PSCustomObject]@{
    ExclusionPath      = ($pref.ExclusionPath -join "; ")
    ExclusionProcess   = ($pref.ExclusionProcess -join "; ")
    ExclusionExtension = ($pref.ExclusionExtension -join "; ")
    ExclusionIpAddress = ($pref.ExclusionIpAddress -join "; ")
}


Write-Host "`n=== Attack Surface Reduction Rules ===" -ForegroundColor Cyan

if ($pref.AttackSurfaceReductionRules_Ids) {
    $pref.AttackSurfaceReductionRules_Ids |
    ForEach-Object {
        $index = [array]::IndexOf($pref.AttackSurfaceReductionRules_Ids, $_)

        [PSCustomObject]@{
            RuleId = $_
            Action = $pref.AttackSurfaceReductionRules_Actions[$index]
        }
    }
}
else {
    Write-Host "No Attack Surface Reduction rules are configured." -ForegroundColor Yellow
}


Write-Host "`n=== Recent Defender Threat Detections ===" -ForegroundColor Cyan

Get-MpThreatDetection -ErrorAction SilentlyContinue |
Sort-Object InitialDetectionTime -Descending |
Select-Object -First 20 `
    InitialDetectionTime,
    LastThreatStatusChangeTime,
    ThreatName,
    ThreatID,
    SeverityID,
    CategoryID,
    ActionSuccess,
    Resources


Write-Host "`n=== Known Threat Catalog Entries on This System ===" -ForegroundColor Cyan

Get-MpThreat -ErrorAction SilentlyContinue |
Select-Object ThreatID, ThreatName, SeverityID, CategoryID, DidThreatExecute


Write-Host "`n=== Recent Defender Operational Events: Detections, Remediation, Errors ===" -ForegroundColor Cyan

Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 100 -ErrorAction SilentlyContinue |
Where-Object {
    $_.Id -in 1006,1007,1008,1011,1116,1117,1118,1119,1120,1121,1123,1124,1150,2000,2001,2003,2004,3002,5007,5013,5014
} |
Select-Object -First 30 `
    TimeCreated,
    Id,
    ProviderName,
    LevelDisplayName,
    Message


Write-Host "`n=== Recent Defender Configuration Changes ===" -ForegroundColor Cyan

Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 200 -ErrorAction SilentlyContinue |
Where-Object { $_.Id -eq 5007 } |
Select-Object -First 20 TimeCreated, Id, Message


Write-Host "`n=== Recent Suspect Files from Defender Events ===" -ForegroundColor Cyan

Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 300 -ErrorAction SilentlyContinue |
Where-Object {
    $_.Id -in 1116,1117,1118,1119,1120,1121
} |
ForEach-Object {
    [PSCustomObject]@{
        TimeCreated = $_.TimeCreated
        EventId     = $_.Id
        Message     = $_.Message
    }
} |
Select-Object -First 20


Write-Host "`n=== Recent Quarantine, Removal, or Remediation Activity ===" -ForegroundColor Cyan

Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 300 -ErrorAction SilentlyContinue |
Where-Object {
    $_.Message -match "quarantine|quarantined|removed|remediated"
} |
Select-Object -First 20 TimeCreated, Id, LevelDisplayName, Message


Write-Host "`n=== Defender Policy Registry Keys ===" -ForegroundColor Cyan

$policyPaths = @(
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender",
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet",
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager"
)

foreach ($path in $policyPaths) {
    Write-Host "`n$path" -ForegroundColor Yellow
    Get-ItemProperty $path -ErrorAction SilentlyContinue
}


Write-Host "`n=== Defender Platform Path and Files ===" -ForegroundColor Cyan

Get-ChildItem "C:\ProgramData\Microsoft\Windows Defender\Platform" -ErrorAction SilentlyContinue |
Sort-Object LastWriteTime -Descending |
Select-Object Name, FullName, LastWriteTime


Write-Host "`n=== Windows Security Center Service Status ===" -ForegroundColor Cyan

Get-Service wscsvc, SecurityHealthService -ErrorAction SilentlyContinue |
Select-Object Name, DisplayName, Status, StartType


Write-Host "`n=== Suspicious Recent Files in Common User-Writable Locations ===" -ForegroundColor Cyan

$lookbackDays = 7

$extensions = @(
    "*.exe",
    "*.dll",
    "*.scr",
    "*.bat",
    "*.cmd",
    "*.ps1",
    "*.vbs",
    "*.js",
    "*.jse",
    "*.hta",
    "*.msi",
    "*.iso",
    "*.img",
    "*.zip",
    "*.rar",
    "*.7z"
)

# These locations will be scanned recursively
$recursiveLocations = @(
    "$env:USERPROFILE\Downloads",
    "$env:USERPROFILE\Desktop",
    "$env:TEMP",
    "C:\Users\Public"
)

foreach ($location in $recursiveLocations) {
    if (Test-Path $location) {
        Write-Host "`nScanning recursively: $location" -ForegroundColor Yellow

        Get-ChildItem -Path $location -Include $extensions -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$lookbackDays) } |
        Select-Object FullName, Length, CreationTime, LastWriteTime
    }
}

# C:\ProgramData is scanned only at the top level, not recursively
$programDataPath = "C:\ProgramData"

if (Test-Path $programDataPath) {
    Write-Host "`nScanning top level only: $programDataPath" -ForegroundColor Yellow

    Get-ChildItem -Path $programDataPath -File -ErrorAction SilentlyContinue |
    Where-Object {
        $_.LastWriteTime -gt (Get-Date).AddDays(-$lookbackDays) -and
        $extensions -contains "*$($_.Extension)"
    } |
    Select-Object FullName, Length, CreationTime, LastWriteTime
}


Write-Host "`n=== Common Persistence Registry Run Keys ===" -ForegroundColor Cyan

$runKeys = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)

foreach ($key in $runKeys) {
    Write-Host "`n$key" -ForegroundColor Yellow
    Get-ItemProperty $key -ErrorAction SilentlyContinue
}


Write-Host "`n=== Non-Microsoft Scheduled Tasks ===" -ForegroundColor Cyan

Get-ScheduledTask -ErrorAction SilentlyContinue |
Where-Object {
    $_.TaskPath -notlike "\Microsoft\Windows\*"
} |
Select-Object TaskName, TaskPath, State, Author


Write-Host "`n=== Recent PowerShell Script Block Logging Events, If Enabled ===" -ForegroundColor Cyan

Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 50 -ErrorAction SilentlyContinue |
Where-Object {
    $_.Id -in 4103,4104
} |
Select-Object -First 20 TimeCreated, Id, Message


Write-Host "`n=== Quick Health Interpretation Flags ===" -ForegroundColor Cyan

[PSCustomObject]@{
    DefenderNotRunning          = ($mpStatus.AMRunningMode -ne "Normal")
    AntivirusDisabled          = (-not $mpStatus.AntivirusEnabled)
    RealTimeProtectionDisabled = (-not $mpStatus.RealTimeProtectionEnabled)
    BehaviorMonitoringDisabled = (-not $mpStatus.BehaviorMonitorEnabled)
    IOAVProtectionDisabled     = (-not $mpStatus.IoavProtectionEnabled)
    OnAccessProtectionDisabled = (-not $mpStatus.OnAccessProtectionEnabled)
    NetworkInspectionDisabled  = (-not $mpStatus.NISEnabled)
    TamperProtectionDisabled   = (-not $mpStatus.IsTamperProtected)
    SignaturesOutOfDate        = $mpStatus.DefenderSignaturesOutOfDate
    RebootRequired             = $mpStatus.RebootRequired
    QuickScanOverdue           = $mpStatus.QuickScanOverdue
    FullScanOverdue            = $mpStatus.FullScanOverdue
}


Write-Host "`n=== Health Check Complete ===" -ForegroundColor Green

try {
    Stop-Transcript | Out-Null
}
catch {
    Write-Host "Transcript was already stopped or could not be stopped cleanly." -ForegroundColor Yellow
}

Write-Host "`nLog saved to:" -ForegroundColor Green
Write-Host $LogPath -ForegroundColor Green

Add-Type -AssemblyName PresentationFramework

$Result = [System.Windows.MessageBox]::Show(
    "Defender health check complete.`n`nLog saved to:`n$LogPath`n`nOpen the log in Notepad?",
    "Defender Health Check",
    "YesNo",
    "Question"
)

if ($Result -eq "Yes") {
    Start-Process notepad.exe -ArgumentList "`"$LogPath`""
}

Write-Host "`nDone." -ForegroundColor Green