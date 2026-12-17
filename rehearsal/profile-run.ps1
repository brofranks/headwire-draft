$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/console.ps1"
$dir = Join-Path $env:RUNNER_TEMP "headwire_v0.4.0-rc.2_windows_$env:HW_ARCH"
$bin = "$dir/headwire.exe"
$conf = Join-Path $env:ProgramData 'Headwire/main.conf'
$pub = Get-Content peer/public.txt
$key = (Get-Content $conf -Raw).Trim()
(Get-Content "$dir/headwire.conf.example" -Raw).Replace('<local private key>', $key).
  Replace('<peer public key>', $pub[0]).
  Replace('<peer discovery key>', $pub[1]).
  Replace('100.64.0.1/32','100.64.0.1/32, fd7a:115c:a1e0:44::1/128').
  Replace('100.64.0.2/32','100.64.0.2/32, fd7a:115c:a1e0:44::2/128').
  Replace('derp.example.com','tc301a.ipn.dev') | Set-Content -Encoding ascii $conf
& $bin check main
if ($LASTEXITCODE -ne 0) { throw 'configuration rejected' }
$before = (Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0').InterfaceIndex
$bad="$dir/nonstandard.conf"
(Get-Content $conf -Raw).Replace('[Interface]',"[Interface]`nMTU = 1400") | Set-Content $bad
$probe=Start-Process $bin -ArgumentList 'run',$bad -NoNewWindow -PassThru -RedirectStandardError "$dir/mtu.log"
if (-not $probe.WaitForExit(12000)) { $probe.Kill(); throw 'nonstandard MTU accepted' }
if ($probe.ExitCode -ne 1 -or (Get-Content "$dir/mtu.log" -Raw) -notmatch 'MTU is fixed') {throw 'unexpected MTU status'}
Write-Output 'PASS nonstandard MTU refused'
function Stop-Node($node) {
    & pwsh -NoProfile -File "$PSScriptRoot/interrupt.ps1" -NodeId $node.Id
    if ($LASTEXITCODE -ne 0) { throw 'Ctrl+C helper failed' }
    if (-not $node.WaitForExit(15000)) { throw 'Ctrl+C timed out' }
    if ($node.ExitCode -ne 0) { throw "graceful exit code $($node.ExitCode)" }
    if ([ConsoleNode]::PipeExists()) { throw 'pipe remained' }
    if (Get-NetAdapter -Name Headwire -ErrorAction SilentlyContinue) { throw 'adapter remained' }
}
Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogAllowed True
Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,LogBlocked | Format-Table
$env:RC_BINARY = $bin
. "$PSScriptRoot/profile.ps1"
$results = 0
for ($iteration = 1; $iteration -le 5; $iteration++) {
    $pidNode = [ConsoleNode]::Start($bin, $conf, "$dir/out$iteration", "$dir/err$iteration")
    $node = Get-Process -Id $pidNode
    $null = $node.Handle
    try {
        $deadline = (Get-Date).AddSeconds(45)
        while ((& $bin ip -4 2>$null) -ne '100.64.0.1') {
            if ($node.HasExited -or (Get-Date) -gt $deadline) { throw 'node startup failed' }
            Start-Sleep -Milliseconds 200
        }
        Get-NetRoute -InterfaceAlias Headwire -DestinationPrefix '100.64.0.2/32' -ErrorAction Stop
        $adapter = Get-NetAdapter -Name Headwire
        if ([guid]$adapter.InterfaceGuid -ne [guid]'69048b9c-a860-4627-a37f-0b4a61c0b38f') { throw 'unexpected adapter GUID' }
        $after = (Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0').InterfaceIndex
        if ($after -contains $adapter.ifIndex -or (Compare-Object @($before) @($after))) {throw 'default route changed'}
        Write-Output "PASS adapter GUID and default routes"
        Get-NetRoute -InterfaceAlias Headwire -DestinationPrefix 'fd7a:115c:a1e0:44::2/128' -ErrorAction Stop
        Set-TestPhase $iteration
        & python.exe -u rehearsal/controls.py 1 $iteration
        $failed=$LASTEXITCODE
        Write-Output "POST-LISTENER state on cycle $iteration"
        Show-ListenerRules
        if ($failed -ne 0) { throw 'payload failure' }
        if (Test-Path "issue$iteration") {
            $results++
            & "$PSScriptRoot/dual-diagnostics.ps1" -Bin $bin -Cycle $iteration
        }
        & $bin show endpoints
        Stop-Node $node
        Write-Output "PASS $env:HW_ARCH graceful shutdown, cycle $iteration"
        $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName Tailscale-In,Tailscale-Process -ErrorAction SilentlyContinue)
        Write-Output "Residual inbound firewall rules: $($rules.DisplayName -join ', ')"
        $rules | Get-NetFirewallApplicationFilter | Select-Object Program | Format-Table
    } finally {
        if (-not $node.HasExited) { $node.Kill() }
        Get-Content "$dir/err$iteration" -Tail 25
    }
}

if ($env:RC_CASE -eq 'authorized') { Remove-NetFirewallRule -Name 'Headwire-test-TCP','Headwire-test-UDP' }
if ($results) { throw "Traffic failures in $results cycles" }
