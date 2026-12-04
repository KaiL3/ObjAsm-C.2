# NetCom / TLS / SRPS runtime tests

PowerShell scripts that drive the NetCom sample programs from outside (no GUI interaction needed).
They were written during the NetCom control-flow review (2026-11-26/29, findings O1, O3, O14, O15,
O17, O19 and O23-O36 in `../../references/known-issues.md`).

Run every script in a fresh process, e.g. `powershell -NoProfile -ExecutionPolicy Bypass -File srpstest.ps1`,
so `Add-Type` never meets an older compiled `SrpsProbe.cs` in the same session.

## Before running

- Build the programs first (`Projects/X/NetCom/...`). For load and timing tests use **release builds**:
  comment out `DEBUG(WND)` in the `SysSetup` line of the server's main `.asm`. A debug build starts the
  DebugCenter, which then takes a whole CPU and slows the program down so much that results look like
  a regression. Restore the line afterwards and close a DebugCenter that a test started.
- TLS tests need the server certificate of the TLS Test server (subject "ObjAsm TLS Test"), see
  `Projects/X/NetCom/TLS Test/TLS Test Server/README.md`. `mutualauthtest.ps1` also needs the test
  client certificate ("ObjAsm Test Client" with private key in CurrentUser\My) and the test CA in a
  trusted root store.
- Ports: Core Test server 25773, TLS Test server 25774, SRPS 25772 (forwarding to 127.0.0.1:25774).
- **Keep the load moderate.** An 8 x 100 MB run through SRPS (before the send backpressure fix, with
  more than 100,000 pending sends) ended in a bluescreen 0x133 DPC_WATCHDOG_VIOLATION in `afd.sys`.
  4 x 50 MB is enough to see every effect.

## Scripts

| Script | Target | What it does |
|---|---|---|
| `nettest.ps1 -Mode plain\|tls -Port n` | running Core Test server (plain) or TLS Test server (tls) | A: 10,000 pipelined ZTC messages (15 MB) on one connection (TLS: echo read back completely); B: 8 interleaved connections; C: 200 connections reset with RST in the middle of a message; D: liveness check |
| `shutdowntest.ps1 -Exe path -Mode plain\|tls -Port n` | starts the server itself | 20 open connections plus a client connecting in a loop, then WM_CLOSE: the server must exit within seconds with exit code 0 |
| `garbagetest.ps1 -Port 25774` | running TLS Test server | TLS handshake + echo, then a garbage TLS record on the raw stream: the server must reset the connection at once (decrypt error path) |
| `truncationtest.ps1 [-KeepLog]` | starts the TLS Test server, **built with `DEBUG(LOG)`** | FIN without close_notify (O15): close_notify + FIN, FIN after data, FIN inside a record, FIN before / inside the ClientHello; checks OnDisconnected `dResult` / OnHandshakeFailed in `NETCOMTLSSERVER.dbg` (written when the server exits) |
| `halfclosetest.ps1 [-Messages n] [-KeepLog]` | starts the TLS Test server, **built with `DEBUG(LOG)`** (writes a temporary INI: Echo=0, InactivityTimeout=3) | TLS shutdown path (O1, O19): server close_notify (Actions > Disconnect all) while the client keeps sending, close_notify answered, FIN only, inactivity timeout; checks result, direction and message count of OnDisconnected |
| `mutualauthtest.ps1 [-KeepLog]` | starts the TLS Test server, **built with `DEBUG(LOG)`**, once per configuration (temporary INI: MutualAuth, ClientThumbprint) | mutual authentication with the example validator `TestClientValidator` (O14): any valid client certificate (thumbprint handed to the protocol), no client certificate, allowed thumbprint, other / invalid thumbprint (E_ACCESSDENIED), no mutual auth (validator not called); checks OnHandshakeComplete / OnHandshakeFailed and the reported thumbprint |
| `tlsbench.ps1` | starts the TLS Test server | `nettest.ps1 -Mode tls` with wall time and server CPU (user/kernel) |
| `srpstest.ps1` | starts TLS Test server + SRPS, configures and starts SRPS through its dialog | bidirectional TLS clients through the proxy, see below |
| `stressclienttest.ps1` | starts Stress Test server + client, drives the client's send dialog | connection lifetime vs. application threads (O17): server killed while the client streams, Disconnect on the destroyed connection, regular cycle, exit (answers the exit prompt); prints windows and wait chains if the exit hangs |

`srpstest.ps1` parameters:

| Parameter | Meaning |
|---|---|
| `-Clients n -MBytes m` | n TLS clients, each writes m MB and reads the echo at the same time (default 4 x 50) |
| `-StallSeconds s -MaxSeconds t` | a client without progress for s seconds counts as stalled; overall limit t |
| `-ReadChunk b -ReadDelayMs d` | slow readers: read b bytes, then sleep d ms (backpressure test) |
| `-CloseWhileBusy` | press Stop, then close SRPS while the clients stream (shutdown under load) |
| `-PromptOpen` | close SRPS without Stop: the exit prompt stays open while the clients stream |
| `-IdleTimeout s` | set the inactivity timeout in the SRPS dialog, then measure when an idle TLS connection is closed |

Output: per client sent/echoed MB, SRPS CPU (user/kernel), maximum connections and IOJobs in use (read
from the SRPS window title every 0.1 s), throughput, CPU while idle afterwards. On a stall it prints the
thread states and the **Wait Chain Traversal** result (`GetThreadWaitChain`): a deadlock between
critical sections shows up as `CYCLE: Thread(a) -> CritSect -> Thread(b) -> CritSect -> Thread(a)`.

`SrpsProbe.cs` (compiled by `srpstest.ps1`) contains `EchoClient` (bidirectional TLS client with
optional slow reader), `Idle` (idle connection timing), `Win` (dialog control) and `Wct` (wait chain
analysis). It can be reused for other targets.

## Reference results (Windows 10, 8 logical CPUs, 2026-11-26, release builds)

| Test | Result |
|---|---|
| SRPS 4 x 50 MB, 16 KB IOJobs in SRPS and TLS server | 0.75-0.85 s (470-533 MB/s through the proxy), SRPS CPU ~2 s, max ~25-240 IOJobs |
| Slow readers 2 x 10 MB, 16 KB per 20 ms | complete in ~20.4 s, no stall |
| SRPS Stop + close while streaming | exit code 0 after 0.5-0.6 s |
| Core / TLS server shutdown with 20 connections + connect loop | exit code 0 after 0.6 s |
| TLS garbage record | connection reset after 0.02-0.04 s |
| TLS truncation (6 cases) | all pass: clean close 0, every FIN without close_notify TLS_TRUNCATED, in the handshake also OnHandshakeFailed |
| TLS half-close (4 cases, 2026-11-29) | all pass: 400 of 400 messages (before the fix 200), FIN only TLS_TRUNCATED, inactivity close_notify reaches the client (before: RST) |
| TLS mutual auth with own validator (6 cases, 2026-11-29) | all pass: identity handed over via `pConnection.pData`, no client certificate 8009030Eh (SEC_E_NO_CREDENTIALS), other / invalid thumbprint 80070005h, validator not called without mutual auth |
| SRPS inactivity timeout 3 s / 5 s | idle connection closed after 3.23 s / 5.14 s |
| Rerun 2026-12-03 after O7, O42, O43, O45 (TLS_SChannelContext C.2.8, NetComConnection C.1.7) | SRPS 4 x 50 MB 0.84 s (476 MB/s), SRPS CPU 2.0 s, max 24 connections / 89 IOJobs; slow readers 4 x 20 MB, 16 KB per 5 ms complete in 19.8 s, no stall; Stop + close exit code 0 after 0.5 s; inactivity timeout 3 s closed after 3.20 s; shutdown 0.6 s, garbage 0.04 s, `nettest.ps1 -Mode tls` A-D pass, truncation 6/6, half-close 4/4, mutual auth 6/6 |
| Rerun 2026-12-03 after O4, O6, O46 (TLS_SChannelContext C.2.10, NetComConnection C.1.8: `Close(FALSE)` sends a FIN first) | SRPS 4 x 50 MB 0.85-0.88 s (455-471 MB/s; the same machine with the HEAD sources in the same hour: 0.91-0.99 s), Stop + close exit code 0 after 0.6 s; shutdown tls / plain 0.6 s, garbage 0.03 s, `nettest.ps1` tls and plain A-D pass, truncation 6/6, half-close 4/4, mutual auth 6/6 |
| Rerun 2026-12-04 after O40, O41 (record handling in TLS_SChannelContext C.2.13, NetComConnection C.1.9) | SRPS 4 x 50 MB 0.81 s (493.8 MB/s), SRPS CPU 2.2 s, max 24 connections / 25 IOJobs; slow readers 2 x 10 MB complete in 19.79 s, no stall; Stop + close exit code 0 after 0.6 s; inactivity timeout 3 s closed after 3.14 s; shutdown tls 0.6 s, garbage 0.02 s, `nettest.ps1 -Mode tls` A-D pass, truncation 6/6, half-close 4/4, mutual auth 6/6; NetCom-only Core server: plain A-D and shutdown 0.6 s |

TLS 1.3 on Windows 10 (2026-12-03): SChannel negotiates TLS 1.2 only. `openssl s_server -msg`
labels the received ClientHello "TLS 1.3" (OpenSSL's label, not the negotiated version); with
TLS 1.2 and 1.3 allowed the ServerHello is TLS 1.2, `curl --tlsv1.3` (Schannel) fails in
AcquireCredentialsHandle with SEC_E_ALGORITHM_MISMATCH, and `s_server -tls1_3` answers the
ObjAsm / curl client with protocol_version. TLS 1.3 tests (O2) need Windows 11 / Server 2022.

**Driving openssl in tests:** with a redirected stdin, `s_server` / `s_client` block on stdin on
Windows and read the socket only after the next input line, and .NET Framework writes a UTF-8 BOM
into a redirected stdin at once (sent as 3 bytes of data). For interactive commands (`r`, `R`)
run `s_server` in its own hidden console and type the keys with `WriteConsoleInput`
(known-issues O44).
