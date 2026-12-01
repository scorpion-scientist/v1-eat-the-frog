#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'EatTheFrog'
$agent = Get-Service FocusAgent -ErrorAction SilentlyContinue
if ($agent -and $agent.Status -ne 'Stopped') { Stop-Service $agent }
$exe = Join-Path $root 'focus-agent.exe'
if (Test-Path (Join-Path $root 'dns-journal.json')) {
    & $exe restore
    if ($LASTEXITCODE -ne 0) { throw 'DNS recovery failed; installation and recovery journal were retained.' }
}
$watchdog = Get-Service FocusWatchdog -ErrorAction SilentlyContinue
if ($watchdog -and $watchdog.Status -ne 'Stopped') { Stop-Service $watchdog }
foreach ($name in 'FocusAgent','FocusWatchdog') {
    if (Get-Service $name -ErrorAction SilentlyContinue) {
        sc.exe delete $name
        if ($LASTEXITCODE -ne 0) { throw "Could not delete $name" }
    }
}
if (Test-Path $root) { Remove-Item -LiteralPath $root -Recurse -Force }
