# TLS shutdown path (review findings O1, O19): the TLS Test server sends close_notify first
# (Actions > Disconnect all = Disconnect(SD_SEND), or its inactivity timeout) while the client
# keeps sending. Data the peer sends before its own close_notify must still be delivered
# (half-close, RFC 8446 6.1), a FIN without the peer's close_notify is TLS_TRUNCATED, and the
# inactivity timeout must not cut off its own close_notify with a RST.
# The server must be built with DEBUG(LOG) (see truncationtest.ps1): the script reads the
# OnDisconnected result, direction and message count from NETCOMTLSSERVER.dbg.
param(
  [int]$Port = 25774,
  [int]$Messages = 200,                                     # messages before and after the close_notify
  [switch]$KeepLog
)
$ErrorActionPreference = "Stop"
$here = Split-Path $MyInvocation.MyCommand.Path
$dir = Join-Path (Resolve-Path "$here\..\..\..\..\..").Path "Projects\X\NetCom\TLS Test\TLS Test Server"
$ini = "$dir\NetComTLSServer.ini"
$TRUNC = "069F6BE7h"                                        # TLS_TRUNCATED = 111111143
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class HcWin {
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
}
"@
$cb = [System.Net.Security.RemoteCertificateValidationCallback]{ param($a, $b, $d, $e) $true }
function Open-Tls {
  $c = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $Port)
  $c.ReceiveTimeout = 8000
  $ns = $c.GetStream()
  $ssl = New-Object System.Net.Security.SslStream($ns, $true, $cb)
  $ssl.AuthenticateAsClient("localhost")
  return @{ C = $c; Ns = $ns; Ssl = $ssl }
}
function Send-Messages($t, $n, $tag) {
  for ($i = 0; $i -lt $n; $i++) {
    $m = [Text.Encoding]::ASCII.GetBytes("$tag message $i`0"); $t.Ssl.Write($m, 0, $m.Length)
  }
}
function Read-End($t) {
  # Reads until the end of the TLS stream: 0 = close_notify (or FIN), exception = reset
  $buf = New-Object byte[] 4096
  try { while (($n = $t.Ssl.Read($buf, 0, 4096)) -gt 0) { } ; return "clean end (close_notify)" }
  catch { return "reset / error: " + $_.Exception.InnerException.Message }
}
function Disconnect-All { [void][HcWin]::PostMessage($script:p.MainWindowHandle, 0x0111, [IntPtr]1202, [IntPtr]::Zero) }  # IDM_DISCONNECT

$hadIni = Test-Path $ini
if ($hadIni) { Copy-Item $ini "$ini.bak" -Force }
Set-Content -Path $ini -Encoding ASCII -Value "[Settings]`r`nEcho=0`r`nInactivityTimeout=3`r`n"
Get-ChildItem $dir -Filter *.dbg | Remove-Item
$p = Start-Process -FilePath "$dir\NetComTLSServer.exe" -WorkingDirectory $dir -PassThru
Start-Sleep -Seconds 2; $p.Refresh()
$cases = @()
try {
  # A) Half-close: server close_notify, the client keeps sending, then answers with close_notify
  $t = Open-Tls
  Send-Messages $t $Messages "A1"; Start-Sleep -Milliseconds 300
  Disconnect-All; Start-Sleep -Milliseconds 500
  Send-Messages $t $Messages "A2"
  $t.Ssl.ShutdownAsync().Wait(); $t.C.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send)
  $cases += @{ Name = "A data after our close_notify"; Expect = "0,1,$(2 * $Messages)"; Client = (Read-End $t) }
  $t.C.Close(); Start-Sleep -Milliseconds 300

  # B) Server close_notify, the client reads it and answers with close_notify + FIN
  $t = Open-Tls
  Disconnect-All; Start-Sleep -Milliseconds 300
  $r = Read-End $t
  $t.Ssl.ShutdownAsync().Wait(); $t.C.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send)
  $cases += @{ Name = "B close_notify answered"; Expect = "0,1,$(2 * $Messages)"; Client = $r }
  Start-Sleep -Milliseconds 300; $t.C.Close(); Start-Sleep -Milliseconds 300

  # C) Server close_notify, the client closes with a FIN only
  $t = Open-Tls
  Disconnect-All; Start-Sleep -Milliseconds 300
  $t.C.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send)
  $cases += @{ Name = "C FIN without close_notify"; Expect = "$TRUNC,1,$(2 * $Messages)"; Client = (Read-End $t) }
  $t.C.Close(); Start-Sleep -Milliseconds 300

  # D) Inactivity timeout (3 s): the server's close_notify must arrive (no RST), then answer it
  $t = Open-Tls
  Start-Sleep -Seconds 5
  $r = Read-End $t
  try { $t.Ssl.ShutdownAsync().Wait(); $t.C.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send) } catch { }
  $cases += @{ Name = "D inactivity timeout"; Expect = "0,1,$(2 * $Messages)"; Client = $r }
  Start-Sleep -Milliseconds 500; $t.C.Close(); Start-Sleep -Milliseconds 300
} finally {
  [void]$p.CloseMainWindow()
  if (-not $p.WaitForExit(15000)) { "server did not exit (HANG)"; Stop-Process -Id $p.Id -Force }
  else { "server exited, code $($p.ExitCode)" }
  Remove-Item $ini -ErrorAction SilentlyContinue
  if ($hadIni) { Move-Item "$ini.bak" $ini -Force }
}

$log = Get-ChildItem $dir -Filter *.dbg | Select-Object -First 1
if (-not $log) { "No debug log found: build the server with DEBUG(LOG)."; exit 2 }
# One event per OnDisconnected: result, direction, messages so far (up to the shutdown)
$events = @(); $cur = @{}
foreach ($line in Get-Content $log.FullName) {
  if ($line -match "ListenerCollection.DestroyItem|NetComEngine.Done") { break }
  if ($line -match "^dResult = ([0-9A-F]+h), NetComTLSServerProtocol.OnDisconnected") { $cur = @{ R = $Matches[1] } }
  elseif ($line -match "^dDirection = (\d+), NetComTLSServerProtocol.OnDisconnected") { $cur.D = $Matches[1] }
  elseif ($line -match "^TestStats.dMessages = (\d+), NetComTLSServerProtocol.OnDisconnected") {
    $events += "{0},{1},{2}" -f ($(if ($cur.R -eq "00000000h") { "0" } else { $cur.R })), $cur.D, $Matches[1]
  }
}
$fail = 0; $i = 0
foreach ($case in $cases) {
  $got = $events[$i]; $i++
  $ok = ($got -eq $case.Expect)
  if (-not $ok) { $fail++ }
  "{0,-4} {1,-32} expected {2,-18} got {3,-18} client: {4}" -f $(if ($ok) { "PASS" } else { "FAIL" }), $case.Name, $case.Expect, $got, $case.Client
}
if ($i -lt $events.Count) { "further events: " + ($events[$i..($events.Count - 1)] -join " | ") }
"result,direction,messages: direction 1 = SD_SEND (we initiated), 2 = SD_BOTH; $TRUNC = TLS_TRUNCATED"
if (-not $KeepLog) { Remove-Item $log.FullName }
if ($fail) { "$fail case(s) failed"; exit 1 } else { "all cases passed" }
