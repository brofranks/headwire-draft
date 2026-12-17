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
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse('100.64.0.1'),17405)
            $listener.Start()
            Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction | Format-Table
            $deadline = (Get-Date).AddMinutes(8)
            do {
                $reply = & curl.exe --noproxy '*' --fail --silent --connect-timeout 2 --max-time 4 http://100.64.0.2:17404/
                if ($LASTEXITCODE -eq 0 -and $reply -eq 'hw040-linux') { break }
                if ((Get-Date) -gt $deadline) { throw 'peer payload timeout' }
                Start-Sleep -Seconds 1
            } while ($true)
            Write-Output "Linux HTTP reply $reply"
            try {
                $accept = $listener.AcceptTcpClientAsync()
                if (-not $accept.Wait(25000)) {
                    Write-Output 'No default inbound connection after 25 seconds'
                    & $bin show transfer
                    & $bin show endpoints
                    Get-NetTCPConnection -LocalPort 17405
                    New-NetFirewallRule -DisplayName 'Headwire temporary fixture' -Action Allow -Direction Inbound -InterfaceAlias Headwire -LocalAddress 100.64.0.1 -RemoteAddress 100.64.0.2 -Protocol TCP -LocalPort 17405
                    if (-not $accept.Wait(90000)) { throw 'return connection timeout' }
                    Write-Output 'Connected after explicit inbound rule'
                } else {
                    Write-Output 'Connected with runner firewall defaults'
                }
                $conn = $accept.Result
                $conn.ReceiveTimeout=10000
                $stream=$conn.GetStream()
                $reader=[IO.StreamReader]::new($stream)
                if ($reader.ReadLine() -ne 'from-linux') { throw 'incorrect incoming payload' }
                $response=[Text.Encoding]::ASCII.GetBytes("from-windows`n")
                $stream.Write($response,0,$response.Length)
                $conn.Close()
                Write-Output 'inbound TCP echo passed'
            } finally { $listener.Stop() }
            & $bin show endpoints
        }
        Stop-Node $node
        Write-Output "PASS $env:HW_ARCH graceful shutdown, cycle $iteration"
    } finally {
        if (-not $node.HasExited) { $node.Kill() }
        Get-Content "$dir/err$iteration" -Tail 25
    }
}
