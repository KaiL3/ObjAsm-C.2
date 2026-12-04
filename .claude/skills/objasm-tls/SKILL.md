---
name: objasm-tls
description: Knowledge base for the ObjAsm TLS/SChannel layer of the NetCom framework (TLS_Context, TLS_SChannelContext, TLS_Connection_Config, TLS_CertValidator / TLS_DefaultCertValidator, TLS_CertProvider and the client/server cert providers, plus the TLS record handling TLS_Context.SendData / ProcessReceived and the NetComConnection TLS helpers ReadReceived, ShutdownSend, QueueSendRaw, FlushPendingTLS, DeliverPlaintext, plus TLS_Context.ApplyConfig). Use this skill whenever you review, debug, extend or use TLS in ObjAsm - handshake, SNI, renegotiation / TLS 1.3 post-handshake messages, close_notify shutdown, certificate validation, mutual auth, SSPI calls (AcquireCredentialsHandle, InitializeSecurityContext, AcceptSecurityContext, EncryptMessage, DecryptMessage), SECBUFFER_EXTRA handling, SEC_E_/SEC_I_ status codes, or building an HTTPS/TLS client or server on NetCom. Also use it when the user mentions schannel.inc, sspi.inc or wincrypt.inc changes for TLS. Load the general `objasm` skill too for language/build conventions.
---

# ObjAsm TLS (SChannel) layer

TLS is an optional per-connection layer inside NetCom: a `NetComConnection` with
`pTLSContext != NULL` routes all received bytes through the TLS state machine and encrypts all
application sends. The implementation is SChannel/SSPI (`TLS_SChannelContext`), behind the abstract
`TLS_Context` interface. Read `references/architecture.md` for the full data flow before changing
receive/send code - most past bugs were ordering, buffer-ownership or state-transition bugs.

## Files and object hierarchy (`Code/Objects`)

| File | Role |
|---|---|
| `TLS_Context.inc` | Abstract base (Primer): state constants `TLS_STATE_*`, search constants, TLS error codes (`AddErrMsg`, base 111111130), `SP_PROT_*` fallbacks, config setters, abstract `ApplyConfig(pConfig)`, abstract `SendData(pConn, pData, dSize)` / `ProcessReceived(pConn)` (the data path NetCom calls). Loaded before NetCom, must not know `NetComConnection` |
| `TLS_SChannelContext.inc/.asm` | SChannel implementation: credentials, ISC/ASC handshake, Encrypt/Decrypt, shutdown, peer validation, buffers (reassembly buffer is internal here since C.2.13), `ApplyConfig` (reads the `TLS_Connection_Config`), `SendData` (fragment + Encrypt + `QueueSendRaw` per record), `ProcessReceived` (receive record state machine), `AbortConnection` |
| `TLS_Connection_Config.inc` | Shareable, thread-safe config container (target name, protocols, cipher ALG_IDs, validator, providers, verify-name, mutual auth). SRWLOCK: setters exclusive, `LockRead`/`UnlockRead` shared (not recursive); no getters for the owned target name / cipher array (O18). Own library; NetCom does not use it (it passes the `OnConfigureTLS` pointer to `TLS_Context.ApplyConfig`) |
| `TLS_CertValidator.inc` | Abstract validator (extension point for own policies): `Validate(pCert, pszServerNameA)`, `ValidateClient(pCert)`; `ValidateEx(pCert, pszServerNameA, pTLSContext, pConnection)` / `ValidateClientEx(pCert, pTLSContext, pConnection)` are what `ValidatePeer` calls, their base implementations forward to the short ones. Rules for own validators in the object header |
| `TLS_DefaultCertValidator.inc` | CertGetCertificateChain + CERT_CHAIN_POLICY_SSL, EKU check, hostname check, fail closed, **no revocation check** |
| `TLS_CertProvider.inc` | Shared store lookup `SearchStore` (subject = substring / thumbprint / serial): of all matches that pass `IsCertUsable` (virtual: valid now, EKU `pRequiredUsage`) and `HasPrivateKey`, the latest NotAfter wins. `FindCert` caches that selection under an SRWLOCK until `min(now + dCertCacheTime, NotAfter)` (default 600 s, `SetCertCacheTime, 0` = off; NULL is not cached; every setter calls `ClearCertCache`) |
| `TLS_ClientCertProvider.inc`, `TLS_ServerCertProvider.inc` | Abstract `GetClientCert` / `GetServerCert(pSNIA, dLen)`; SNI contract: checked lowercase zero-terminated stack copy (`CopySNIHostname`, max `TLS_MAX_SNI_LENGTH`) or NULL |
| `TLS_DefaultClientCertProvider.inc`, `TLS_DefaultServerCertProvider.inc` | CurrentUser\MY resp. LocalMachine\MY lookup |
| `NetComConnection.inc` | TLS hooks: `Admit` (server start), `OnConnected` (client start), `OnReceived` -> `TLS_Context.ProcessReceived` (CritSect held), `QueueSend` (state switch -> `TLS_Context.SendData`), `Disconnect` (close_notify); `Admit`/`OnConnected` pass the config to `TLS_Context.ApplyConfig`. Helpers the context calls back ("TLS internal helpers" in `NetCom.inc`): `ReadReceived` (drain of the RcvIOJobChain), `DeliverPlaintext`, `QueueSendRaw`, `FlushPendingTLS`, `ShutdownSend` (FIN + DISCONNECTED once). NetCom knows no record format and no context buffer (O40/O41, NetComConnection C.1.9) |
| `NetComProtocol.inc` | Callbacks `OnConfigureTLS`, `OnHandshakeComplete`, `OnHandshakeFailed` |
| `NetComSupervisor.inc` | TLS shutdown timeout (`dTLSShutdownTimeout`, 5 s) |
| `Code/Inc/Windows/sspi.inc`, `schannel.inc`, `wincrypt.inc` | API declarations (A and W variants!) |

Inheritance: `Primer -> TLS_Context -> TLS_SChannelContext`; `Primer -> TLS_CertProvider ->
TLS_Client/ServerCertProvider -> TLS_Default...`; `Primer -> TLS_CertValidator ->
TLS_DefaultCertValidator`. Library order is in `Code/Objects/Build/ObjectsX.lst`
(`TLS_CertValidator, TLS_CertProvider, TLS_Client/ServerCertProvider, TLS_Context, ...`).

## Invariants - do not break these

1. **One thread per connection at a time.** `NetComEngine.WorkerJob` enters the connection
   lock before every completion, and only one WSARecv is outstanding (the next one is posted
   inside the critical section). Application-thread entry points (`QueueSend`, `Disconnect`,
   `Close`, `QueueDestroy`) enter the same recursive lock. Every new TLS entry point must do the
   same. The lock is always used through **`[xsi].pCritSect`** (never `addr [xsi].CritSect`,
   which only `Init`/`Done` touch): a partner created with `NetComConnection.NewPartner` shares the
   CritSect of its lock owner, so a connection pair (e.g. SRPS client/server side) is processed by
   one thread at a time and code working on both sides cannot form lock cycles. The lock owner is
   destroyed only after its partners (`dLockUsers`).
   **Application threads never use a stored connection pointer directly**: the engine destroys
   connections at any time and the pool even releases their memory. Keep (pointer,
   `dConnectionId`) - `ConnectTo` returns the ID in edx - and work between
   `NetComEngine.AcquireConnection` (TRUE = still alive, lock held) and `ReleaseConnection`, or
   iterate `ConnectionChain` under the pool lock with TryEnter on each connection.
2. **Receive order comes from `RcvIOJobChain`**, not from completion order.
   `NetComConnection.ReadReceived` (called by `ProcessReceived`) reads only consecutive IOJobs
   flagged `IOF_JOB_COMPLETED` from the front of the chain into the reassembly buffer; an IOJob
   that does not fit is consumed partially (buf advanced, rest stays first in the chain).
3. **Reassembly buffer ownership.** `pReassemblyBuffer/dReassemblyUsed/pDeferredExtra` are internal
   to `TLS_SChannelContext` (since C.2.13; NetCom never touches them). `Decrypt` returns plaintext
   *inside* this buffer and records any SECBUFFER_EXTRA in `pDeferredExtra`; `ProcessReceived` must
   let `DeliverPlaintext` consume the plaintext and **then** MemShift the extra data. Handshake
   EXTRA is computed from the end of the input (`KeepExtra`, ISC/ASC do not set pvBuffer) and must
   be kept **before** `AllocateBuffers` may reallocate.
4. **Encrypt buffer is reused** - `SendData` queues each record with `QueueSendRaw` (copies into
   IOJobs) before the next `Encrypt`. Plaintext per record `<= StreamSizes.cbMaximumMessage`. A
   record that cannot be encrypted or queued completely breaks the record sequence: state ERROR +
   `AbortConnection` (Encrypt failure: OnError `TLS_ENCRYPT_ERROR`; short `QueueSendRaw`: NetCom
   reported the cause, abort only if not `NCC_CLOSED`). Return = plaintext of completely queued
   records.
5. **Application data is never sent in clear.** `QueueSend`: DATA -> `SendData`; NONE/HANDSHAKE ->
   `PendingSendChain` (flushed by `FlushPendingTLS` when the state becomes DATA, also after
   renegotiation; `ProcessReceived` stops if the state is no longer DATA after the flush);
   SHUTDOWN/ERROR -> rejected (returns 0). `QueueSendRaw` only carries SSPI tokens and records
   that `SendData` encrypted.
6. **Target name is always ANSI** (`StrNewA`/`StrW2NewStrA`), therefore the SSPI calls are the
   explicit `...A` variants (`InitializeSecurityContextA`, `AcquireCredentialsHandleA`,
   `QueryContextAttributesA`) in every string build. Keep it that way.
7. **Fail closed.** Client: `ISC_REQ_MANUAL_CRED_VALIDATION`, so SChannel validates nothing;
   `ValidatePeer` requires a certificate, a validator and (with `bVerifyServerName`) a target name.
   Server with `bMutualAuth`: `ASC_REQ_MUTUAL_AUTH` (= 2; `20000h` would be ASC_REQ_INTEGRITY) and
   `ValidateClientEx` (server credentials with `SCH_CRED_NO_SYSTEM_MAPPER`: no Windows account
   mapping). Never turn a validation error into success. The default validator accepts every
   client certificate with clientAuth EKU from the trust stores; who may connect is decided by an
   own validator (derive from `TLS_DefaultCertValidator`, `ACall` first, then the own policy; see
   `TestClientValidator` in the TLS Test server).
8. **Certificate contexts**: providers return a context the caller frees; SChannel keeps its own
   reference after `AcquireCredentialsHandle`, so `CertFreeCertificateContext` right after it.
9. **Protocol callbacks** (`IsDataComplete?`, `ProcessData`, `OnHandshake*`, `OnError`) run inside
   TLS code (`ProcessReceived`, `SendData`): they must preserve `xbx/xsi/xdi` (use `uses`) and may
   call `QueueSend`/`Disconnect` (recursive CritSect) but must not touch the reassembly buffer.
10. **Layer boundary.** `TLS_Context` is loaded before NetCom and must not reference
   `NetComConnection`; code that calls NetCom methods goes into `TLS_SChannelContext` (loaded
   after NetCom). NetCom calls only `ApplyConfig`, `Start*Handshake`, `SendData`,
   `ProcessReceived`, `Shutdown`, `GetState` and reads `bHandshakeDone`; `Encrypt`, `Decrypt`,
   `ProcessHandshakeData` are engine internals (still abstract in `TLS_Context`). Reference:
   `Help/NetCom/*/TLS-Architecture.adoc`, section "Layer Boundary NetCom / TLS Context".

## Using TLS in an application (checklist)

NetCom does **not** create or free TLS contexts. In the protocol object:
- `Allocate(pConn)`: `New TLS_SChannelContext`, **`OCall xax::TLS_SChannelContext.Init, pConn`**,
  store it in `[pConn].pTLSContext`. (Allocate runs in `NetComConnection.Init`, i.e. before
  accept/connect.) `New` only copies the template: without `Init` there is no default validator,
  and every client handshake ends in `TLS_CERTIFICATE_INVALID` (111111134) after a successful
  SSPI handshake - seen in the TLS Test client on 2026-10-12. If `New` fails, **return an error
  code** (and free what Allocate already allocated): the connection is then discarded. Returning 0
  without a context runs the connection in plaintext (O16).
- `OnConfigureTLS(pConn)`: return a shared `TLS_Connection_Config` (or NULL for context defaults).
  Validator and certificate providers must **outlive every connection**: the context references
  them and credentials may be (re-)acquired later. Target name and cipher suites are copied into
  the context (since O6, TLS_Context C.2.7); keep the config together with validator/providers
  until `Protocol.Done` anyway. The setters may run while workers call `ApplyConfig` (SRWLOCK
  since TLS_Connection_Config C.2.3, O18); a change applies to connections set up afterwards, a
  validator/provider replaced by a setter must still outlive the connections that use it. Code
  that reads `pTargetName` / `pCipherSuites` directly must do it between `LockRead` and
  `UnlockRead` and copy what it needs.
- Server: set a `TLS_ServerCertProvider` (config or context); client: `SetTargetName` for SNI and
  hostname validation (otherwise the handshake fails closed while `bVerifyServerName` is TRUE).
- Read received plaintext from **`[pConn].PlaintextChain`**, not `RcvIOJobChain` (that one holds
  ciphertext on TLS connections). Existing sample protocols scan `RcvIOJobChain` - they are not
  TLS-ready as they are.
- `OnDisconnected(pConn, dDirection, dResult)`: `dResult == TLS_TRUNCATED` means the peer closed
  with a FIN but without close_notify. A protocol that takes the connection end as end of message
  (HTTP/1.0 body, streams without length) must treat the last message as incomplete then.
- `Release(pConn)`: `Destroy [pConn].pTLSContext` and clear the pointer.
- Run the engine **with a `NetComSupervisor`**: TLS shutdown timeout, TLS handshake timeout
  (`dHandshakeTimeout`, initial handshake only, counted from StartTime) and inactivity timeout live
  there; without it a peer that never answers close_notify keeps the connection forever. Since
  NetComSupervisor C.1.1 accepted server connections are supervised too, so a server needs a
  sensible `dInactivityTimeout` (default 10 s) set on the template before `NetComEngine.Init`.
- IOJob buffer size (last argument of `NetComEngine.Init`): use at least 16 KB + 1 KB for TLS
  instead of `MSS_ETHERNET_IPVX`, so a full TLS record (16 KB plaintext + header/trailer) fits into
  one IOJob and a WSARecv fetches up to a record at once (TLS Test: `TT_IOJOB_BUFFER_SIZE`). With
  1460 B every record took 12 sends, the TLS server needed ~40 % more CPU and a proxy chain half the
  throughput. The send watermarks count IOJobs, so adapt `dSndHighWtrMrk`/`dSndLowWtrMrk` to the
  buffer size where they matter (SRPS sets them per connection in Allocate).
- Receive limit: `NetComProtocol.dMaxRcvBuffered` (default 1 MB, 0 = off) caps the unconsumed bytes
  per connection (RcvIOJobChain + PlaintextChain); exceeding it aborts the connection with
  `OnError(NCCN_RCV_LIMIT_EXCEEDED)`. Set it on the protocol (template or instance) to at least the
  largest message the protocol has to buffer.
- Flow control (legitimate slow consumer, e.g. proxy): `PauseReceive` / `ResumeReceive` on the
  connection - never set `NCC_RCV_PAUSED` directly. While paused no WSARecv is posted (TCP zero
  window throttles the peer), peer FIN/RST is seen only after resume, the supervisor applies
  `dRcvPauseTimeout` instead of the inactivity timeout; `Disconnect` lifts the pause.
- Link `Secur32.lib`, `Crypt32.lib`, `schannel.lib` (SslGetServerIdentity); include
  `WinSock2.inc`, `wincrypt.inc`, `sspi.inc`/`schannel.inc`.
- Object order: `TLS_Context` **before** `NetCom` (the TLS Test programs load
  `TLS_Context, TLS_Connection_Config, TLS_CertValidator` together before NetCom), then
  `TLS_CertProvider`, the providers, `TLS_DefaultCertValidator`, `TLS_SChannelContext` (MakeObjects and
  LoadObjects alike). NetCom itself includes `TLS_Context` only as definition (O38) and does not use
  `TLS_Connection_Config` at all (O39: `TLS_Context.ApplyConfig`), so NetCom without TLS links no TLS
  code; loading `TLS_Context` after NetCom stops with `TLS_Context Error: load TLS_Context before NetCom`.
  `TLS_SChannelContext` needs `TLS_Connection_Config` and `NetCom` before it.

## Reviewing or changing TLS code

- Start from `references/known-issues.md`: it lists what was already analysed, what was fixed and
  what is still open, with the reasoning. Update it when you fix or find something.
- `known-issues.md` is the detailed review log (fork only). The public view of the open items is
  `Help/NetCom/{DE,EN}/Roadmap.adoc` (same O-numbers), implemented changes go into
  `Help/NetCom/{DE,EN}/CHANGELOG.adoc` under "Unveröffentlicht" / "Unreleased", larger plans are
  proposals in `Help/NetCom/{DE,EN}/Proposals/`. Keep all of them in sync, DE and EN together.
- For any SSPI call, check: input/output SecBuffer types, `*_REQ_ALLOCATE_MEMORY` + `FreeContextBuffer`,
  EXTRA handling, the A/W variant, and every SEC_I_ status (CONTINUE_NEEDED, INCOMPLETE_CREDENTIALS,
  RENEGOTIATE, CONTEXT_EXPIRED) and SEC_E_INCOMPLETE_MESSAGE.
- Trace each error path to: state `TLS_STATE_ERROR`, `dLastError` = original status,
  `OnHandshakeFailed`/`OnError` once, `Disconnect`. No leaked tokens, cert contexts or IOJobs.
- Check every return code from ISC/ASC/ACH/QueryContextAttributes before using output.
- In 64-bit `invoke`, do not pass `eax`/`xax` as an argument when a later stack argument is a memory
  operand - the assembler may load it through `rax` first. Use a local (see `TLS_CertProvider.SearchStore`).
- Source files contain CP1252 bytes (`TLS_SChannelContext.inc`, `NetComConnection.inc`): edit
  byte-exactly (Edit tool only for ASCII files; otherwise a Latin-1 round trip script).

## Verifying

TLS test programs: `Projects/X/NetCom/TLS Test` (server + client, in git since b843a1b8).
Since 1.1.0 both have File > Settings (TLS versions, ciphers, mutual auth, certificate search,
timeouts, receive limit; stored in `<exe>.ini`), shared code in `TLS_TestCommon.inc` /
`TLS_TestSettingsDlg.inc/.rc`, server echo + Actions menu (pause/resume/disconnect/abort), client
test options (no delimiter, raw handshake trickle). The server can be driven headless from
PowerShell with `System.Net.Security.SslStream` (accept-all callback): handshake + echo, trickle
(raw `16 03 01 02 00` then 1 byte/s), receive limit (write MBs without ZTC, then wait and Read to
see the RST); write `RcvLimitKB=` etc. into the INI before starting the exe and delete it after.
Cipher restriction (`SetCipherSuites` -> `SCHANNEL_CRED.palgSupportedAlgs`, ALG_IDs): SChannel only
restricts the algorithm classes that appear in the list (tested 2026-11-25 on Windows 10: `6610`
alone -> AES 256 + SHA-384 + ECDHE; `660E, 800C, 800D, AE06, 2400, A400` -> AES 128 + SHA-256).
The host list comes from `QueryCredentialsAttributes(SECPKG_ATTR_SUPPORTED_ALGS)`; CryptFindOIDInfo
has no names for AES/SHA-2/ECDHE/ECDSA ALG_IDs.
Minimum check after a change: assemble all TLS objects in all four variants with the repo as
`OBJASM_PATH`:

```bash
bash .claude/skills/objasm-tls/scripts/assemble_tls.sh "<scratch dir>"
```

The script assembles (no lib, nothing in the repo is touched) every TLS/NetCom object for
64W/64A/32W/32A into `<scratch dir>/<variant>` and prints the first errors per object.

Assembling proves syntax and macro expansion only. Behaviour needs a running client/server.
Ready-made runtime tests are in **`scripts/nettest/`** (see its README): pipelined load with resets
against the Core Test and TLS Test servers, shutdown under load, a garbage TLS record, truncation
(FIN without close_notify), TLS half-close / inactivity close_notify and mutual authentication
with the example validator (all three need a `DEBUG(LOG)` build of the TLS Test server), and SRPS with
bidirectional TLS clients, slow readers, shutdown and inactivity timeout, plus a deadlock check via
Wait Chain Traversal. Use release builds (no `DEBUG(WND)`) and moderate load. Beyond that, test
against `openssl s_server`/`s_client` or `curl -v --resolve host:port:127.0.0.1`, including SNI with
a large ClientHello, mutual auth, peer close_notify, local Disconnect, and TLS 1.3 on Windows 11 /
Server 2022 (Windows 10 SChannel does not negotiate TLS 1.3).
Drive `openssl s_server` / `s_client` through a console, not through a redirected stdin: on
Windows they then block on stdin and read the socket only after each input line, which breaks
renegotiation tests (known-issues O44).

## Debugging

- `dLastError` keeps the original SECURITY_STATUS/HRESULT; `TranslateError` maps common codes
  (CHR strings via `CStr`, ANSI or WIDE like the build; O10). `OnHandshakeFailed(pConn, dLastError)`
  receives it too.
- `TLS_SChannelContext.ProcessReceived` already has `DbgDec [xsi].dState, "TLS State"` /
  `"DATA: ResBuf"` probes.
- Frequent codes: `80090318` SEC_E_INCOMPLETE_MESSAGE (need more data), `80090331`
  SEC_E_ALGORITHM_MISMATCH (protocol/cipher), `80090325` untrusted root, `800B010F` CN mismatch,
  `800B0109` untrusted root (validator), `80090327` cert unknown, `00090320`
  SEC_I_INCOMPLETE_CREDENTIALS (server wants client cert), `00090321` SEC_I_RENEGOTIATE,
  `00090317` SEC_I_CONTEXT_EXPIRED (peer close_notify). Own codes (AddErrMsg, values shift if
  entries are inserted): `111111142` TLS_HANDSHAKE_TIMEOUT, `111111143` (`069F6BE7h`)
  TLS_TRUNCATED = peer FIN without close_notify (OnDisconnected `dResult`; during the handshake
  also OnHandshakeFailed/OnError). Many peers (e.g. .NET SslStream without ShutdownAsync) skip
  close_notify, so TLS_TRUNCATED is normal for them; it matters for protocols framed by the close.
  `111111144` TLS_SHUTDOWN_FAILED = our close_notify could not be generated/queued
  (`TLS_SChannelContext.Shutdown`), Disconnect fell back to a plain TCP shutdown.
  `111111145` TLS_RENEGOTIATION_DATA_LOST = the peer sent application data during a TLS 1.2
  renegotiation, which SChannel cannot deliver (O42). A fatal alert of the peer (e.g. after it
  rejected our certificate) arrives as TLS_DECRYPT_ERROR with dLastError `80090326`
  SEC_E_ILLEGAL_MESSAGE. Do not `Close, TRUE` in OnHandshakeFailed: the RST discards our alert
  (O45). `111111146` (`069F6BEAh`) TLS_RECORD_OVERFLOW = a record longer than the reassembly
  buffer (OnHandshakeFailed; after the handshake TLS_DECRYPT_ERROR with this dLastError, O4).
  `111111140` TLS_BUFFER_ALLOC_FAILED also means "cipher suite restriction could not be copied"
  (fail closed, O6). A WSA code (e.g. 10054) in OnHandshakeFailed = transport error during the
  initial handshake (first send/receive error only, NetComConnection.OnError, O46).
- ASC that rejects the ClientHello (80090331) returns **no** alert token (cbBuffer 0, no
  ASC_RET_EXTENDED_ERROR); `SendRejectAlert` writes the 7-byte alert record in clear
  (protocol_version 70 / handshake_failure 40). Our client sees a peer's alert in ISC as 80090326.
- **closesocket with a pending overlapped receive sends an RST** and the peer loses unread data
  (measured 2026-12-03, `scratch o46/rsttest.ps1`). NetCom keeps one WSARecv outstanding, so
  `Close(FALSE)` calls `shutdown(SD_SEND)` first (NetComConnection C.1.8). Never rely on a bare
  closesocket being graceful.
- Shutdown semantics (since O1/O19, 2026-11-29): after our close_notify (`NCC_TLS_SHUTDOWN_PENDING`)
  the peer's data is still decrypted and delivered until its close_notify
  (`TLS_Context.bCloseNotifyReceived`); after the peer's close_notify everything is ignored.
  Never `Close(TRUE)` right after `Disconnect` on a TLS connection - the RST discards the queued
  close_notify; `QueueDestroy` and let the answer or the TLS shutdown timeout finish it.
- `SysSetup ..., DEBUG(LOG)` writes the Dbg output to `<SRC>.dbg` in the working directory, but
  only when the program exits; scripts can parse it (see `scripts/nettest/truncationtest.ps1`).
