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
for ($iteration = 1; $iteration -le 2; $iteration++) {
    $pidNode = [ConsoleNode]::Start($bin, $conf, "$dir/out$iteration", "$dir/err$iteration")
    $node = Get-Process -Id $pidNode
    $null = $node.Handle
    try {
        $deadline = (Get-Date).AddSeconds(45)
        while ((& $bin ip 2>$null) -ne '100.64.0.1') {
            if ($node.HasExited -or (Get-Date) -gt $deadline) { throw 'node startup failed' }
            Start-Sleep -Milliseconds 200
        }
        Get-NetRoute -InterfaceAlias Headwire -DestinationPrefix '100.64.0.2/32' -ErrorAction Stop
        $adapter = Get-NetAdapter -Name Headwire
        if ([guid]$adapter.InterfaceGuid -ne [guid]'69048b9c-a860-4627-a37f-0b4a61c0b38f') { throw 'unexpected adapter GUID' }
        $after = (Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0').InterfaceIndex
        if ($after -contains $adapter.ifIndex -or (Compare-Object @($before) @($after))) {throw 'default route changed'}
        Write-Output "PASS adapter GUID and default routes"
        if ($iteration -eq 1) {
            Get-NetConnectionProfile | Select-Object InterfaceAlias, NetworkCategory | Format-Table
            Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True
            $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse('100.64.0.1'),17406)
            $listener.Start()
            $accept=$listener.AcceptTcpClientAsync()
            $python=(Get-Command python.exe).Source
            $echo = Start-Process $python -ArgumentList 'rehearsal/echo.py' -NoNewWindow -PassThru
            $until=(Get-Date).AddSeconds(15)
            while (!(Get-NetTCPConnection -State Listen -LocalPort 17405 -ErrorAction SilentlyContinue)) {
                if ($echo.HasExited -or (Get-Date) -gt $until) { throw 'listener failed to start' }
                Start-Sleep -Milliseconds 200
            }
            $deadline = (Get-Date).AddMinutes(8)
            do {
                $reply = & curl.exe --noproxy '*' --fail --silent --connect-timeout 2 --max-time 4 http://100.64.0.2:17404/
                if ($LASTEXITCODE -eq 0 -and $reply -eq 'hw040-linux') { break }
                if ((Get-Date) -gt $deadline) { throw 'peer payload timeout' }
                Start-Sleep -Seconds 1
            } while ($true)
            Write-Output "Linux HTTP reply $reply"
            if ($accept.Wait(20000)) {
                $conn=$accept.Result
                $conn.ReceiveTimeout=8000
                $stream=$conn.GetStream()
                $reader=[IO.StreamReader]::new($stream)
                if ($reader.ReadLine() -ne 'compare') {throw 'wrong value'}
                $stream.WriteByte(65)
                $conn.Close()
                Write-Output 'PASS pwsh listener'
            } else {
                Write-Output 'TIMEOUT pwsh listener'
                Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True | Where-Object Action -eq Block | Select-Object DisplayName | Format-Table
                Get-Content "$env:SystemRoot\system32\LogFiles\Firewall\pfirewall.log" -ErrorAction SilentlyContinue | Select-String '100.64.0.2 100.64.0.1' | Select-Object -Last 8
            }
            $listener.Stop()
            if (-not $echo.WaitForExit(15000)) {
                Write-Output 'No inbound traffic with initial rules'
                & $bin show transfer
                & $bin show endpoints
                Get-NetAdapterStatistics -Name Headwire | Format-List
                Get-NetTCPConnection -LocalPort 17405
                Get-Content "$env:SystemRoot\system32\LogFiles\Firewall\pfirewall.log" -ErrorAction SilentlyContinue | Select-String '100.64.0.2 100.64.0.1' | Select-Object -Last 5
                New-NetFirewallRule -DisplayName 'Headwire echo' -Direction Inbound -Action Allow -Program $python -Protocol TCP -LocalPort 17405 -LocalAddress 100.64.0.1 -RemoteAddress 100.64.0.2 | Out-Null
                if (-not $echo.WaitForExit(30000)) {
                    & $bin show transfer
                    Get-Content "$env:SystemRoot\system32\LogFiles\Firewall\pfirewall.log" -ErrorAction SilentlyContinue | Select-String '100.64.0.2 100.64.0.1' | Select-Object -Last 5
                    throw 'return connection timeout'
                }
                Write-Output 'Connected after explicit inbound rule'
            } else {
                Write-Output 'Connected with runner firewall defaults'
            }
            if ($echo.ExitCode -ne 0) { throw 'echo failed' }
            & $bin show endpoints
        }
        Stop-Node $node
        Write-Output "PASS $env:HW_ARCH graceful shutdown, cycle $iteration"
    } finally {
        if (-not $node.HasExited) { $node.Kill() }
        Get-Content "$dir/err$iteration" -Tail 25
    }
}
