# Windows quickstart

Extract the ZIP and open PowerShell as Administrator in the extracted
directory, alongside `headwire.exe` and `wintun.dll`. Windows host networking
is experimental. It requires the Tailscale service to be absent and rejects
DNS nameservers and default routes.

For a first profile, create `main.conf` under `%ProgramData%\Headwire`.
Restrict access before adding the private key. Use a new file for these
commands so an existing profile keeps its keys.

```powershell
$dir = Join-Path $env:ProgramData Headwire
$conf = Join-Path $dir main.conf
New-Item -ItemType Directory -Force $dir | Out-Null
if (Test-Path $conf) { throw "$conf already exists" }
Copy-Item .\headwire.conf.example $conf
icacls $conf /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F'
if ($LASTEXITCODE -ne 0) { throw 'Could not protect main.conf' }
$key = .\headwire.exe genkey
(Get-Content $conf -Raw).Replace('<local private key>', $key) |
    Set-Content -Encoding ascii $conf
$key | .\headwire.exe pubkey
$key | .\headwire.exe discokey
Remove-Variable key
notepad $conf
```

Give the two printed public keys to the other peer. In the editor, enter its
public and discovery keys and replace `derp.example.com` with your relay
hostname. Configure the other peer with interface address `100.64.0.2/32`,
this node's public keys, `AllowedIPs = 100.64.0.1/32`, and the same relay
region. Only traffic for the peer address uses the tunnel.

```powershell
.\headwire.exe check main
.\headwire.exe run main
```

In a second elevated PowerShell in the same directory, run
`.\headwire.exe ip` and `.\headwire.exe ping 100.64.0.2`. Press Ctrl+C in
the first window to stop the tunnel.
