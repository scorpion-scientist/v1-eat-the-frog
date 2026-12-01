#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string]$ApiOrigin,
    [string]$DeviceName = $env:COMPUTERNAME,
    [string]$Binary = "$PSScriptRoot\focus-agent.exe"
)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'EatTheFrog'
if ((Test-Path $root) -or (Get-Service FocusAgent,FocusWatchdog -ErrorAction SilentlyContinue)) {
    throw 'A Focus installation already exists. Run uninstall.ps1 first.'
}
$null = New-Item -ItemType Directory -Path $root
function Invoke-Checked($Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program returned $LASTEXITCODE" }
}
try {
    # The services run as SYSTEM. Only SYSTEM and local Administrators may
    # change binaries, journals, or the machine-scoped DPAPI credential.
    Invoke-Checked icacls.exe @($root, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
    $exe = Join-Path $root 'focus-agent.exe'
    Copy-Item -LiteralPath $Binary -Destination $exe
    Invoke-Checked $exe @('setup')
    Invoke-Checked $exe @('enroll', $ApiOrigin, $DeviceName)
    $null = New-Service FocusWatchdog -BinaryPathName ('"' + $exe + '" watchdog') -StartupType Automatic
    $null = New-Service FocusAgent -BinaryPathName ('"' + $exe + '" service') -StartupType Automatic -DependsOn FocusWatchdog
    foreach ($service in 'FocusWatchdog','FocusAgent') {
        Invoke-Checked sc.exe @('failure', $service, 'reset=', '86400', 'actions=', 'restart/5000/restart/15000/restart/60000')
        Invoke-Checked sc.exe @('failureflag', $service, '1')
    }
    Start-Service FocusAgent
} catch {
    & "$PSScriptRoot\uninstall.ps1"
    throw
}
