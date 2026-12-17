$program = (& python.exe -c 'import sys; print(sys.executable)').Trim()
function Show-ListenerRules {
    $rules = @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore | Where-Object { $_.Program -ieq $program } | Get-NetFirewallRule | Where-Object { $_.Direction -eq 'Inbound' })
    Write-Output "Listener policy count: $($rules.Count)"
    $rules | Select-Object DisplayName, Action, Enabled, Profile | Format-Table
}
function Set-TestPhase($cycle) {
    Write-Output "Phase $env:RC_CASE cycle $cycle"
    if ($env:RC_CASE -eq 'authorized' -and $cycle -eq 1) {
        foreach ($proto in 'TCP','UDP') {
            New-NetFirewallRule -Name "Headwire-test-$proto" -DisplayName "Headwire-test-$proto" -Direction Inbound -Action Allow -Profile Private -Program $program -Protocol $proto -LocalPort 17445 -LocalAddress '100.64.0.1','fd7a:115c:a1e0:44::1' -RemoteAddress '100.64.0.2','fd7a:115c:a1e0:44::2' | Out-Null
        }
    }
    $limit=(Get-Date).AddSeconds(50)
    do {
        $policy = @(Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName Tailscale-In -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' })
        $profile = Get-NetConnectionProfile -InterfaceAlias Headwire -ErrorAction SilentlyContinue
        if ($profile.NetworkCategory -eq 'Private' -and $policy.Count -eq 2) { break }
        if ((Get-Date) -gt $limit) {throw "private profile or inbound rules missing" }
        Start-Sleep -Milliseconds 250
    } while ($true)
    Write-Output "PASS private profile with two address rules before listener"
    Show-ListenerRules
}
