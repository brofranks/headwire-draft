param([string]$Bin,[int]$Cycle)
$ErrorActionPreference='Stop'
Write-Output "Windows diagnostics for cycle $Cycle"
& $Bin show endpoints
& $Bin show transfer
Get-NetConnectionProfile | Select-Object InterfaceAlias,NetworkCategory | Format-Table
Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName Tailscale-In,Tailscale-Process -ErrorAction SilentlyContinue | Select-Object DisplayName,Profile,Action,Enabled | Format-Table
Get-NetTCPConnection -LocalPort 17445,17446 -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,State | Format-Table
Get-NetUDPEndpoint -LocalPort 17445 -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort | Format-Table
Get-NetAdapterStatistics -Name Headwire | Format-List
Get-Content "$env:SystemRoot\system32\LogFiles\Firewall\pfirewall.log" -ErrorAction SilentlyContinue | Select-String '100.64.0.2 100.64.0.1|fd7a:115c:a1e0:44::2 fd7a:115c:a1e0:44::1' | Select-Object -Last 14
