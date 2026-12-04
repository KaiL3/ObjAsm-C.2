# TLS data flow and state machine

## Contents
1. State machine
2. Start of a connection (client / server)
3. Receive path (`OnReceived` -> `TLS_Context.ProcessReceived`)
4. Handshake step (`ProcessHandshakeData`)
5. Data phase (`Decrypt`, `DeliverPlaintext`)
6. Send path (`QueueSend` -> `TLS_Context.SendData` / `PendingSendChain`)
7. Shutdown (close_notify) and FIN handling
8. Credentials, SNI, certificates, validation
9. Layer boundary NetCom / TLS context (O40/O41)

## 1. State machine (`TLS_Context.GetState`)

```
NONE --StartClient/ServerHandshake--> HANDSHAKE --ISC/ASC SEC_E_OK + ValidatePeer ok--> DATA
HANDSHAKE --any error / validation failure--> ERROR (OnHandshakeFailed, OnError, Disconnect)
DATA --DecryptMessage SEC_I_RENEGOTIATE--> HANDSHAKE (TLS 1.2 reneg / TLS 1.3 post-handshake) --> DATA
DATA --DecryptMessage SEC_I_CONTEXT_EXPIRED (peer close_notify)--> SHUTDOWN
DATA --local Disconnect(SD_SEND|SD_BOTH) -> Shutdown()--> SHUTDOWN
DATA --DecryptMessage other error--> ERROR
```

`bHandshakeDone` makes `OnHandshakeComplete` fire only for the first handshake. `bIsClient`
selects ISC (client) vs ASC (server) everywhere.

## 2. Start

- **Client** `NetComConnection.OnConnected`: `OnConfigureTLS` -> `TLS_Context.ApplyConfig` ->
  `StartClientHandshake` (InitCredentials OUTBOUND, anonymous, `dwSessionLifespan = 1` = no session
  cache; allocate reassembly buffer `TLS_MAX_RECORD_SIZE`; first ISC with `pTargetName` -> ClientHello
  via `SendToken`) -> `QueueReceive` -> protocol `OnConnected`.
- **Server** `NetComConnection.Admit(TRUE)`: bind to IOCP -> `OnConfigureTLS` -> `TLS_Context.ApplyConfig` ->
  `StartServerHandshake` (state HANDSHAKE, reassembly buffer only; credentials are deferred until
  the ClientHello is complete so SNI can choose the certificate) -> `QueueReceive`.
- Failure to start: `OnHandshakeFailed` + `OnError`, then Disconnect (client) or
  QueueDestroy + Close (server).

## 3. Receive path

`NetComEngine.WorkerJob` (holding the connection CritSect) sets `IOF_JOB_COMPLETED` and calls
`OnReceived`. That posts the next WSARecv first (so at most one receive is outstanding), then for
TLS calls `TLS_Context.ProcessReceived(pConn)` (CritSect entered again, recursive) and
`CheckRcvLimit` afterwards. `TLS_SChannelContext.ProcessReceived` loops (`@@Cycle`):

1. `NetComConnection.ReadReceived(pFree, dFree)` copies consecutive completed IOJobs from the front
   of `RcvIOJobChain` into the free part of the reassembly buffer; an IOJob that does not fit is
   consumed partially (WSABuf.buf advanced, dBytesConsumed reduced, stays first); fully consumed
   IOJobs go back to the pool. A full buffer is processed first (no read).
2. Stop if nothing new was copied (except on the first pass).
3. Dispatch on `[xsi].dState`: HANDSHAKE -> `@@HandshakeLoop`; DATA -> `@@DecryptLoop`; SHUTDOWN ->
   decrypt loop while `NCC_TLS_SHUTDOWN_PENDING` (half-close), otherwise discard the buffer;
   ERROR -> `ReadReceived(NULL, 0)` discards the remaining completed IOJobs.

A zero-byte receive (FIN) is handled in `OnReceived` itself (see 7).

## 4. Handshake step (`TLS_SChannelContext.ProcessHandshakeData`)

Input = whole reassembly buffer. Two SecBuffers in (`TOKEN`, `EMPTY` for EXTRA), one out (`TOKEN`,
SSPI-allocated).
- `SEC_I_CONTINUE_NEEDED`: send token, `KeepExtra` (moves unconsumed tail to buffer start).
- `SEC_E_OK`: send token, `KeepExtra`, then `@@HandshakeComplete`: `ValidatePeer` (failure:
  `SendValidationAlert` = fatal alert via `GenerateControlToken(SCHANNEL_ALERT_TOKEN)`, O45) ->
  `QueryContextAttributesA(STREAM_SIZES)` -> CONNECTION_INFO (`dNegotiatedProtocol`) ->
  `AllocateBuffers` (grows buffers, keeps content) -> DATA ->
  `OnHandshakeComplete` (first time only).
- Renegotiation input (TLS 1.2, O42): `ClassifyHandshakeData` limits the ISC/ASC input to the
  records in front of the first application data record (content type 23); `KeepExtra` keeps
  unconsumed input AND the data behind the input (assumes pData = reassembly buffer start).
- `SEC_I_INCOMPLETE_CREDENTIALS` (client): one attempt: get cert from `pClientCertProvider`,
  re-acquire credentials with it, retry ISC with the same input. Without a provider or a
  certificate, retry ISC with the current credentials (empty certificate list, the server decides;
  O43). A second INCOMPLETE_CREDENTIALS fails the handshake.
- `SEC_E_INCOMPLETE_MESSAGE`: free token, keep buffer unchanged, wait for more data - unless
  `CheckIncompleteRecord` finds that the first incomplete record cannot fit into the reassembly
  buffer (or the buffer is full): then fail with TLS_RECORD_OVERFLOW (O4). SChannel consumes
  complete records one by one, also mid-message (24 KB Certificate message OK with the 18437-byte
  buffer); its own limit for fragmented handshake messages lies between 24 and 42 KB
  (`SEC_E_ILLEGAL_MESSAGE`, registry `Messaging\MessageLimit*`).
- Anything else: send the alert token if any, `dLastError = status`, `@@HandshakeFailed`.

`ProcessReceived` repeats the step while it consumes data; when the state becomes DATA it calls
`FlushPendingTLS` and continues with the decrypt loop for data that followed the Finished message
(it stops if the flush aborted the connection, i.e. the state is no longer DATA).

## 5. Data phase

`Decrypt` (4 SecBuffers: DATA + 3 EMPTY) on the reassembly buffer:
- `SEC_E_OK`: plaintext pointer/size into the buffer; EXTRA remembered in `pDeferredExtra`.
- `SEC_E_INCOMPLETE_MESSAGE`: 0 bytes, OK (record overflow: TLS_DECRYPT_ERROR, dLastError =
  TLS_RECORD_OVERFLOW, see above).
- `SEC_I_RENEGOTIATE`: state HANDSHAKE, EXTRA shifted to the front; `ProcessReceived` calls
  `ProcessHandshakeData` once even with 0 bytes. SChannel facts (measured 2026-12-02, Win10):
  from SEC_I_RENEGOTIATE on, DecryptMessage returns SEC_E_CONTEXT_EXPIRED (80090317) for every
  record, also if ISC is never called (a HelloRequest cannot be ignored); ISC swallows an
  application data record (CONTINUE_NEEDED, no output, no EXTRA/DATA in 4 input buffers) and
  DecryptMessage never returns it later. So `ProcessReceived` (HandshakeLoop) ends the connection
  with `AbortConnection(TLS_RENEGOTIATION_DATA_LOST)` = OnError + QueueDestroy + Close(TRUE) when
  `ClassifyHandshakeData` reports TLS_HSDATA_APPDATA. Not for TLS 1.3 (outer type always 23).
- `SEC_I_CONTEXT_EXPIRED`: state SHUTDOWN.
- Error: state ERROR, `ProcessReceived` -> `AbortConnection(TLS_DECRYPT_ERROR)` (OnError +
  QueueDestroy + Close(TRUE)).

`DeliverPlaintext` copies the plaintext into IOJobs (pool buffer size), appends them to
`PlaintextChain` and runs `IsDataComplete?` / `ProcessData` like the non-TLS path, trimming consumed
bytes from `PlaintextChain`. Only after that is the deferred EXTRA shifted.

## 6. Send path

`QueueSend` (enters CritSect):
- DATA: `FlushPendingTLS` first (byte order), then if not `NCC_SND_PAUSED`
  `TLS_Context.SendData(pConn, pData, dSize)` (`TLS_SChannelContext`): fragments to
  `StreamSizes.cbMaximumMessage`, `Encrypt` each block (header | data | trailer in
  `pEncryptBuffer`), `QueueSendRaw` copies the record into SEND IOJobs (`DoSndIOJob`) before the
  next `Encrypt`. Encrypt failure -> state ERROR + `AbortConnection(TLS_ENCRYPT_ERROR)`;
  `QueueSendRaw` short -> state ERROR + `AbortConnection(0)` unless `NCC_CLOSED` (NetCom reported
  the WSA error / NCCN_OUT_OF_MEMORY). Returns the plaintext of the completely queued records.
- NONE / HANDSHAKE: copy into `PendingSendChain` IOJobs (not sent).
- SHUTDOWN / ERROR: return 0.

Tokens (`SendToken`) go through `QueueSendRaw`, which stops only at `NCC_CLOSED` (never at
`NCC_SND_PAUSED`, O3).

## 7. Shutdown and FIN

- **Local** `Disconnect(SD_SEND|SD_BOTH)` in DATA: `Shutdown()` = `ApplyControlToken(SCHANNEL_SHUTDOWN)`
  + ISC/ASC -> close_notify via `SendToken`; on success flag `NCC_TLS_SHUTDOWN_PENDING`, no TCP
  shutdown yet. On failure (`TLS_SHUTDOWN_FAILED`, state ERROR) Disconnect does the TCP shutdown at
  once and posts DISCONNECTED with that error.
  Half-close: while PENDING, `ProcessReceived` goes to the decrypt loop in TLS_STATE_SHUTDOWN and
  delivers the peer's data; `Decrypt` keeps the SHUTDOWN state on SEC_I_RENEGOTIATE. The peer's
  close_notify (`SEC_I_CONTEXT_EXPIRED` -> `bCloseNotifyReceived`) completes it: rest of the buffer
  ignored, `NetComConnection.ShutdownSend(NO_ERROR, SD_SEND)` = PENDING cleared,
  `shutdown(SD_SEND)` (unless NCC_CLOSED), NCC_SHUTDOWN_SND_LOCAL, DISCONNECTED once. Peer FIN
  instead -> `OnReceived` FIN branch: `ShutdownSend(TLS_TRUNCATED, SD_SEND)`. Peer silent ->
  `NetComSupervisor` closes abortively after `dTLSShutdownTimeout` (from LastTime, refreshed by
  every completion).
- **Peer** close_notify (`SEC_I_CONTEXT_EXPIRED`): reply with our close_notify unless the peer already
  sent FIN (`NCC_SHUTDOWN_SND_REMOTE`), then `ShutdownSend(NO_ERROR, SD_RECEIVE)`. The reply also needs
  `ApplyControlToken(SCHANNEL_SHUTDOWN)` first: without it ISC/ASC generate a renegotiation
  (HelloRequest / ClientHello) instead of the close_notify (O7, fixed in C.2.6).
- **FIN without close_notify** (truncation): `ShutdownSend(TLS_TRUNCATED, SD_RECEIVE)` =
  `shutdown(SD_SEND)` + DISCONNECTED with `dDisconnectError = TLS_TRUNCATED` (OnDisconnected
  `dResult`), only if nothing was posted before (return TRUE = posted by this call).
  During the initial handshake (`bHandshakeDone == FALSE`, state NONE/HANDSHAKE) additionally
  `OnHandshakeFailed` + `OnError(NULL)` with TLS_TRUNCATED and QueueDestroy + Close (skipped
  if a send/receive error was reported before: NCE_SEND/NCE_RECEIVE). A send/receive error in
  that phase: `NetComConnection.OnError` calls `OnHandshakeFailed(WSA code)` before the protocol's
  OnError, only for the first error (NCE_SEND/NCE_RECEIVE still clear, O46). With
  `NCC_SHUTDOWN_SND_LOCAL` set the sequence is already complete; after our own close_notify
  (`NCC_TLS_SHUTDOWN_PENDING`) a FIN answer is TLS_TRUNCATED too (direction SD_SEND).
- Supervisor inactivity timeout: `Disconnect(SD_SEND)` + `QueueDestroy`; `Close(TRUE)` only if no
  close_notify is pending (the RST would discard it).
- `OnError` suppresses expected errors after `NCC_CLOSED` or after a TLS half-close.
- `DISCONNECTED` / `CLOSED` are posted as synthetic IOCP completions exactly once
  (`NCC_DISCONNECT_POSTED`, `..._DELIVERED` flags gate destruction).

## 8. Credentials, SNI, certificates

- `InitCredentials(dUsage, pSNI, dSNILen)`: `SCHANNEL_CRED` v4 with `grBitEnabledProtocols`,
  optional `palgSupportedAlgs` (pointer from config, not copied), `SCH_USE_STRONG_CRYPTO`; server
  gets the certificate from `GetServerCert(pSNI, dSNILen)`; client `SCH_CRED_NO_DEFAULT_CREDS`.
  Package name `"Microsoft Unified Security Protocol Provider"` (UNISP_NAME_A).
- SNI (server): `SslGetServerIdentity(pData, dDataSize, &pName, &dLen, 0)`; `pName` points into the
  buffer (no allocation, not zero-terminated - use `dLen`). Only evaluated once, when credentials
  are created; the code waits until the first TLS record is complete.
- Providers: `FindCert` returns the cached selection (default 600 s, never beyond NotAfter) or calls
  `SearchStore`, which opens the system store read-only, finds by subject string (CHR type of the
  build), SHA-1 thumbprint (`CRYPT_HASH_BLOB`) or serial (`CRYPT_INTEGER_BLOB`, little endian as in
  CERT_INFO), and requires an accessible private key (`CryptAcquireCertificatePrivateKey`).
- Validation: `TLS_DefaultCertValidator` is used via its template (`$ObjTmpl`) - stateless, shared
  by all connections. Validators must stay stateless or be per connection.
  `ValidatePeer` (after ISC/ASC SEC_E_OK, before StreamSizes / state DATA) queries
  SECPKG_ATTR_REMOTE_CERT_CONTEXT and calls `ValidateEx(pCert, pTargetName or NULL, xsi,
  pConnection)` on the client or, only with bMutualAuth, `ValidateClientEx(pCert, xsi, pConnection)`
  on the server; then it frees the cert context. The call runs on the worker thread inside the
  connection CritSect; a validator in a shared config runs concurrently for different connections.
  Any result != S_OK -> TLS_CERTIFICATE_INVALID, dLastError = result. Per-connection results (the
  client identity) go into `[pConnection].pData`, which the protocol owns. In TLS 1.2 the server's
  Finished is already sent when the server validator rejects: the client sees a completed handshake
  and then the close.

## 9. Layer boundary NetCom / TLS context

Since TLS_Context C.2.8 / TLS_SChannelContext C.2.13 / NetComConnection C.1.9 (O40, O41):

- NetCom -> context: `ApplyConfig`, `StartClientHandshake` / `StartServerHandshake`, `SendData`,
  `ProcessReceived`, `Shutdown`, `GetState`; reads `bHandshakeDone` (OnError, FIN branch,
  supervisor). NetCom never calls `Encrypt` / `Decrypt` / `ProcessHandshakeData` (still abstract
  in TLS_Context - candidates to drop from the interface for a second engine).
- Context -> NetCom ("TLS internal helpers" in NetCom.inc): `ReadReceived`, `DeliverPlaintext`,
  `QueueSendRaw`, `FlushPendingTLS`, `ShutdownSend`, plus `QueueDestroy` / `Close(TRUE)` via
  `AbortConnection`; reads `dFlags` (NCC_TLS_SHUTDOWN_PENDING, NCC_SHUTDOWN_SND_REMOTE,
  NCC_CLOSED) and `pProtocol`.
- `TLS_Context` is loaded before NetCom and must not reference NetComConnection; all code that
  calls NetCom lives in `TLS_SChannelContext` (loaded after NetCom). A second engine (OpenSSL)
  implements `SendData` / `ProcessReceived` with its own buffers.
- Size (64W, coffsyms): NetCom 16,587 -> 15,235 B; TLS_SChannelContext 7,917 -> 9,253 B.
- Public description: `Help/NetCom/*/TLS-Architecture.adoc`, section "Layer Boundary NetCom / TLS
  Context".
