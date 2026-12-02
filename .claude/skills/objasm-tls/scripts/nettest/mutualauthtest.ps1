# Mutual authentication with an own certificate validator (review finding O14): the TLS Test
# server requires a client certificate and validates it with its example validator
# (TestClientValidator, TLS_CertValidator.ValidateClientEx). The validator keeps the default checks,
# compares the SHA-1 thumbprint with the INI key ClientThumbprint and hands the thumbprint to the
# protocol (pConnection.pData), which reports it in OnHandshakeComplete.
# Needs the test client certificate (CN=ObjAsm Test Client, with private key) in CurrentUser\My and
# the test CA in a trusted root store. The server must be built with DEBUG(LOG) (see
# truncationtest.ps1): the script reads OnHandshakeComplete / OnHandshakeFailed from
# NETCOMTLSSERVER.dbg. Every session writes a temporary INI and restores a pre-existing one.
param(
  [int]$Port = 25774,
  [switch]$KeepLog
)
$ErrorActionPreference = "Stop"
$here = Split-Path $MyInvocation.MyCommand.Path
$dir = Join-Path (Resolve-Path "$here\..\..\..\..\..").Path "Projects\X\NetCom\TLS Test\TLS Test Server"
$ini = "$dir\NetComTLSServer.ini"
$DENIED = "80070005h"                                       # E_ACCESSDENIED from the example validator

$clientCert = Get-ChildItem Cert:\CurrentUser\My |
  Where-Object { $_.Subject -match "(^|, )CN=ObjAsm Test Client(,|$)" -and $_.HasPrivateKey } | Select-Object -First 1
if (-not $clientCert) { "Client certificate 'CN=ObjAsm Test Client' with private key not found in CurrentUser\My."; exit 2 }
$tp = $clientCert.Thumbprint                                # hex, upper case
$tpSpaced = ($tp -split '(..)' | Where-Object { $_ }) -join ':'   # exercises the hex parser
$tpOther = "00112233445566778899AABBCCDDEEFF00112233"

$cb = [System.Net.Security.RemoteCertificateValidationCallback]{ param($a, $b, $d, $e) $true }
$sel = [System.Net.Security.LocalCertificateSelectionCallback]{
  param($s, $target, $local, $remote, $issuers)
  if ($local -and $local.Count -gt 0) { return $local[0] } else { return $null }
}
function Test-Client([bool]$withCert) {
  $c = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $Port)
  $c.ReceiveTimeout = 5000
  $ssl = New-Object System.Net.Security.SslStream($c.GetStream(), $false, $cb, $sel)
  $col = New-Object System.Security.Cryptography.X509Certificates.X509CertificateCollection
  if ($withCert) { [void]$col.Add($clientCert) }
  try {
    $ssl.AuthenticateAsClient("localhost", $col, [System.Security.Authentication.SslProtocols]::Tls12, $false)
    $m = [Text.Encoding]::ASCII.GetBytes("mutual auth`0"); $ssl.Write($m, 0, $m.Length)
    $buf = New-Object byte[] 64; $n = $ssl.Read($buf, 0, 64)
    $r = if ($n -gt 0) { "echo $n bytes" } else { "closed by the server" }
  } catch {
    $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
    $r = "error: " + $e.Message
  }
  try { $ssl.Close() } catch { }
  $c.Close(); Start-Sleep -Milliseconds 300
  return $r
}

function Invoke-Session([string]$settings, [object[]]$cases) {
  Set-Content -Path $ini -Encoding ASCII -Value "[Settings]`r`n$settings`r`n"
  Get-ChildItem $dir -Filter *.dbg | Remove-Item
  $p = Start-Process -FilePath "$dir\NetComTLSServer.exe" -WorkingDirectory $dir -PassThru
  Start-Sleep -Seconds 2; $p.Refresh()
  $clients = @()
  try { foreach ($case in $cases) { $clients += Test-Client $case.Cert } }
  finally {
    [void]$p.CloseMainWindow()
    if (-not $p.WaitForExit(15000)) { "server did not exit (HANG)"; Stop-Process -Id $p.Id -Force }
  }
  $log = Get-ChildItem $dir -Filter *.dbg | Select-Object -First 1
  if (-not $log) { "No debug log found: build the server with DEBUG(LOG)."; exit 2 }
  # One event per handshake: OK, OK:<thumbprint> (validator identity) or <OnHandshakeFailed dError>
  $events = @(); $lines = @(Get-Content $log.FullName)
  for ($i = 0; $i -lt $lines.Count; $i++) {
    $line = $lines[$i]
    if ($line -match "ListenerCollection.DestroyItem|NetComEngine.Done") { break }
    if ($line -match "OnHandshakeComplete - TLS session established") { $events += "OK" }
    elseif ($line -match "^dError = ([0-9A-F]+h), NetComTLSServerProtocol.OnHandshakeFailed") { $events += $Matches[1] }
    elseif ($line -match "^MEMORY DUMP of .*Client certificate" -and $events.Count -gt 0) {
      # DbgMem lines: "<address>: 0Fh ABh ... :H <formatted bytes>" - read the part before ":H"
      $hex = ""; $j = $i + 1
      while ($j -lt $lines.Count -and $lines[$j] -match "^[0-9A-F]{8,16}: (.*?)\s*:H ") {
        $hex += ([regex]::Matches($Matches[1], "([0-9A-F]{2})h") | ForEach-Object { $_.Groups[1].Value }) -join ""
        $j++
      }
      $events[$events.Count - 1] = "OK:" + $hex
    }
  }
  if ($KeepLog) { Copy-Item $log.FullName "$($log.FullName).$($script:session).txt" -Force }
  Remove-Item $log.FullName
  $script:session++
  for ($k = 0; $k -lt $cases.Count; $k++) {
    $got = $events[$k]; $case = $cases[$k]
    # FAIL = any OnHandshakeFailed code (depends on how SChannel ends a handshake without cert)
    $ok = if ($case.Expect -eq "FAIL") { $got -and $got -notlike "OK*" } else { $got -eq $case.Expect }
    if (-not $ok) { $script:fail++ }
    "{0,-4} {1,-44} expected {2,-12} got {3,-12} client: {4}" -f $(if ($ok) { "PASS" } else { "FAIL" }),
      $case.Name, $(if ($case.Expect -like "OK:*") { "OK:<cert>" } else { $case.Expect }),
      $(if ($got -eq "OK:$tp") { "OK:<cert>" } else { $got }), $clients[$k]
  }
  if ($cases.Count -lt $events.Count) { "further events: " + ($events[$cases.Count..($events.Count - 1)] -join " | ") }
}

$hadIni = Test-Path $ini
if ($hadIni) { Copy-Item $ini "$ini.bak" -Force }
$script:fail = 0; $script:session = 1
try {
  "client certificate: $($clientCert.Subject) $tp"
  Invoke-Session "MutualAuth=1`r`nClientThumbprint=" @(
    @{ Name = "A1 any valid client cert";        Cert = $true;  Expect = "OK:$tp" },
    @{ Name = "A2 no client cert";               Cert = $false; Expect = "FAIL" })
  Invoke-Session "MutualAuth=1`r`nClientThumbprint=$tpSpaced" @(
    @{ Name = "B1 allowed thumbprint";           Cert = $true;  Expect = "OK:$tp" })
  Invoke-Session "MutualAuth=1`r`nClientThumbprint=$tpOther" @(
    @{ Name = "C1 other thumbprint configured";  Cert = $true;  Expect = $DENIED })
  Invoke-Session "MutualAuth=1`r`nClientThumbprint=XYZ" @(
    @{ Name = "D1 invalid setting (fail closed)"; Cert = $true; Expect = $DENIED })
  Invoke-Session "MutualAuth=0`r`nClientThumbprint=$tpOther" @(
    @{ Name = "E1 no mutual auth (no validator call)"; Cert = $true; Expect = "OK" })
} finally {
  Remove-Item $ini -ErrorAction SilentlyContinue
  if ($hadIni) { Move-Item "$ini.bak" $ini -Force }
}
"OK:<cert> = handshake complete, validator stored the client thumbprint; $DENIED = E_ACCESSDENIED"
if ($script:fail) { "$($script:fail) case(s) failed"; exit 1 } else { "all cases passed" }
