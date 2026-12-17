param([int]$NodeId)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/console.ps1"
[ConsoleNode]::Interrupt($NodeId)
try {
    if (-not (Get-Process -Id $NodeId -ErrorAction SilentlyContinue)) { exit 0 }
    Wait-Process -Id $NodeId -Timeout 15 -ErrorAction SilentlyContinue
} finally { [ConsoleNode]::Detach() }
