$program = (& python.exe -c 'import sys; print(sys.executable)').Trim()
Write-Output "Test server $program"
function Show-ListenerRules {
    $rules = @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore | Where-Object { $_.Program -ieq $program } | Get-NetFirewallRule | Where-Object { $_.Direction -eq 'Inbound' })
    Write-Output "Inbound application rules for the fixture: $($rules.Count)"
    $rules | Select-Object DisplayName, Action, Enabled, Profile, PolicyStoreSourceType | Format-Table
    $rules | Get-NetFirewallPortFilter | Select-Object Protocol, LocalPort | Format-Table
}
function Set-TestPhase($cycle) {
    if ($cycle -eq 3) {
        foreach ($proto in 'TCP','UDP') {
            New-NetFirewallRule -Name "Headwire-test-$proto" -DisplayName "Headwire-test-$proto" -Direction Inbound -Action Allow -Profile Private -Program $program -Protocol $proto -LocalPort 17445 -LocalAddress '100.64.0.1','fd7a:115c:a1e0:44::1' -RemoteAddress '100.64.0.2','fd7a:115c:a1e0:44::2' | Out-Null
        }
    }
    if ($cycle -eq 5) { Remove-NetFirewallRule -Name 'Headwire-test-TCP','Headwire-test-UDP' }
    Write-Output "PRE-LISTENER state on cycle $cycle"
    Get-NetConnectionProfile -ErrorAction SilentlyContinue | Select-Object InterfaceAlias,NetworkCategory | Format-Table
    Show-ListenerRules
}
