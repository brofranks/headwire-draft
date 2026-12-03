$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/console.ps1"
$name = "headwire_v0.4.0-rc.1_windows_$env:HW_ARCH"
$dir = Join-Path $env:RUNNER_TEMP $name
Expand-Archive "release/$name.zip" -DestinationPath $env:RUNNER_TEMP
Get-FileHash "release/$name.zip"
$bin = "$dir/headwire.exe"
$confDir = Join-Path $env:ProgramData 'Headwire'
New-Item -Force -ItemType Directory $confDir | Out-Null
$conf = Join-Path $confDir main.conf
Copy-Item "$dir/headwire.conf.example" $conf
icacls $conf /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F'
if ($LASTEXITCODE -ne 0) { throw 'ACL failure' }
$key = & $bin genkey
(Get-Content $conf -Raw).Replace('<local private key>', $key).
  Replace('<peer public key>', $env:HW_PEER).
  Replace('<peer discovery key>', $env:HW_DISCO).
  Replace('derp.example.com','tc301a.ipn.dev') | Set-Content -Encoding ascii $conf
& $bin check main
if ($LASTEXITCODE -ne 0) { throw 'configuration rejected' }
@(($key | & $bin pubkey), ($key | & $bin discokey)) | Set-Content -Encoding ascii public.txt
