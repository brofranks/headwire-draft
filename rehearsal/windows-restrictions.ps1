$ErrorActionPreference='Stop'
$name="headwire_v0.4.0-rc.2_windows_$env:HW_ARCH"
Expand-Archive "release/$name.zip" -DestinationPath $env:RUNNER_TEMP
$bin="$env:RUNNER_TEMP/$name/headwire.exe"
$key=& $bin genkey
$peer=(& $bin genkey) | & $bin pubkey
$base="[Interface]`nPrivateKey = $key`nAddress = 100.64.0.1/32`n"
function Refused($conf,$message) {
    $file="$env:RUNNER_TEMP/check.conf"
    $conf | Set-Content $file
    $cmd=Start-Process $bin -ArgumentList "run",$file -PassThru -NoNewWindow -RedirectStandardError "$file.log"
    try {
        if (-not $cmd.WaitForExit(12000)) { throw 'unexpected running node' }
        if ($cmd.ExitCode -ne 1 -or (Get-Content "$file.log" -Raw) -notmatch $message) {throw "unexpected result for $message"}
        if (Get-NetAdapter -Name Headwire -ErrorAction SilentlyContinue) { throw 'left an adapter' }
        Write-Output "PASS $message"
    } finally { if (-not $cmd.HasExited) {$cmd.Kill()} }
}
Refused ($base+"DNS = 192.0.2.53") 'DNS nameservers'
foreach($prefix in '0.0.0.0/0','::/0'){
    Refused ($base+"[Peer]`nPublicKey = $peer`nEndpoint = 192.0.2.1:51820`nAllowedIPs = $prefix") 'default routes'
}
if (Get-Service Tailscale -ErrorAction SilentlyContinue) {throw 'runner already has a Tailscale service'}
New-Service -Name Tailscale -BinaryPathName "$env:SystemRoot/system32/cmd.exe" -StartupType Manual | Out-Null
try {Refused $base 'Tailscale service to be absent'} finally {sc.exe delete Tailscale}
