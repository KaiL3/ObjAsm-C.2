# TLS data flow and state machine

## Contents
1. State machine
2. Start of a connection (client / server)
3. Receive path (`OnReceived` -> `OnReceivedTLS`)
4. Handshake step (`ProcessHandshakeData`)
5. Data phase (`Decrypt`, `DeliverPlaintext`)
6. Send path (`QueueSend` -> `QueueSendTLS` / `PendingSendChain`)
7. Shutdown (close_notify) and FIN handling
8. Credentials, SNI, certificates, validation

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
TLS calls `OnReceivedTLS`, which loops (`@@Cycle`):

1. Drain consecutive completed IOJobs from `RcvIOJobChain` into the reassembly buffer; partially
   consume an IOJob if the buffer is nearly full; free fully consumed IOJobs.
2. Stop if nothing new was copied (except on the first pass).
3. Dispatch on state: HANDSHAKE -> `@@HandshakeLoop`; DATA -> `@@DecryptLoop`; SHUTDOWN -> discard
   buffer, finish a locally initiated shutdown (`shutdown(SD_SEND)`, post DISCONNECTED); ERROR ->
   free remaining completed IOJobs.

A zero-byte receive (FIN) is handled in `OnReceived` itself (see 7).

## 4. Handshake step (`TLS_SChannelContext.ProcessHandshakeData`)

Input = whole reassembly buffer. Two SecBuffers in (`TOKEN`, `EMPTY` for EXTRA), one out (`TOKEN`,
SSPI-allocated).
- `SEC_I_CONTINUE_NEEDED`: send token, `KeepExtra` (moves unconsumed tail to buffer start).
- `SEC_E_OK`: send token, `KeepExtra`, then `@@HandshakeComplete`: `ValidatePeer` (failure:
  `SendValidationAlert` = fatal alert via `GenerateControlToken(SCHANNEL_ALERT_TOKEN)`, O45) ->
  `QueryContextAttributesA(STREAM_SIZES)` -> CONNECTION_INFO (`dNegotiatedProtocol`) ->
  `AllocateBuffers` (grows buffers, keeps content) -> `dMaxMessageSize` -> DATA ->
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

`OnReceivedTLS` repeats the step while it consumes data; when the state becomes DATA it calls
`FlushPendingTLS` and continues with the decrypt loop for data that followed the Finished message.

## 5. Data phase

`Decrypt` (4 SecBuffers: DATA + 3 EMPTY) on the reassembly buffer:
- `SEC_E_OK`: plaintext pointer/size into the buffer; EXTRA remembered in `pDeferredExtra`.
- `SEC_E_INCOMPLETE_MESSAGE`: 0 bytes, OK (record overflow: TLS_DECRYPT_ERROR, dLastError =
  TLS_RECORD_OVERFLOW, see above).
- `SEC_I_RENEGOTIATE`: state HANDSHAKE, EXTRA shifted to the front; `OnReceivedTLS` calls
  `ProcessHandshakeData` once even with 0 bytes. SChannel facts (measured 2026-12-02, Win10):
  from SEC_I_RENEGOTIATE on, DecryptMessage returns SEC_E_CONTEXT_EXPIRED (80090317) for every
  record, also if ISC is never called (a HelloRequest cannot be ignored); ISC swallows an
  application data record (CONTINUE_NEEDED, no output, no EXTRA/DATA in 4 input buffers) and
  DecryptMessage never returns it later. So `OnReceivedTLS` (HandshakeLoop / AfterHandshakeStep)
  ends the connection with OnError(TLS_RENEGOTIATION_DATA_LOST) + QueueDestroy + Close(TRUE) when
  `ClassifyHandshakeData` reports TLS_HSDATA_APPDATA. Not for TLS 1.3 (outer type always 23).
- `SEC_I_CONTEXT_EXPIRED`: state SHUTDOWN.
- Error: state ERROR, `TLS_DECRYPT_ERROR` -> `OnError` + `Disconnect(SD_BOTH)`.

`DeliverPlaintext` copies the plaintext into IOJobs (pool buffer size), appends them to
`PlaintextChain` and runs `IsDataComplete?` / `ProcessData` like the non-TLS path, trimming consumed
bytes from `PlaintextChain`. Only after that is the deferred EXTRA shifted.

## 6. Send path

`QueueSend` (enters CritSect):
- DATA: `FlushPendingTLS` first (byte order), then if not `NCC_SND_PAUSED` `QueueSendTLS`:
  fragments to `dMaxMessageSize`, `Encrypt` each block (header | data | trailer in
  `pEncryptBuffer`), copies the record into SEND IOJobs (`DoSndIOJob`).
- NONE / HANDSHAKE: copy into `PendingSendChain` IOJobs (not sent).
- SHUTDOWN / ERROR: return 0.

Tokens (`SendToken`) go through `QueueSendRaw`, which stops early when `NCC_SND_PAUSED` is set.

## 7. Shutdown and FIN

- **Local** `Disconnect(SD_SEND|SD_BOTH)` in DATA: `Shutdown()` = `ApplyControlToken(SCHANNEL_SHUTDOWN)`
  + ISC/ASC -> close_notify via `SendToken`; on success flag `NCC_TLS_SHUTDOWN_PENDING`, no TCP
  shutdown yet. On failure (`TLS_SHUTDOWN_FAILED`, state ERROR) Disconnect does the TCP shutdown at
  once and posts DISCONNECTED with that error.
  Half-close: while PENDING, `OnReceivedTLS` goes to the decrypt loop in TLS_STATE_SHUTDOWN and
  delivers the peer's data; `Decrypt` keeps the SHUTDOWN state on SEC_I_RENEGOTIATE. The peer's
  close_notify (`SEC_I_CONTEXT_EXPIRED` -> `bCloseNotifyReceived`) completes it: PENDING cleared,
  `shutdown(SD_SEND)` + DISCONNECTED(SD_SEND, NO_ERROR), rest of the buffer ignored. Peer FIN
  instead -> `OnReceived` FIN branch: our FIN, DISCONNECTED(SD_SEND, TLS_TRUNCATED). Peer silent ->
  `NetComSupervisor` closes abortively after `dTLSShutdownTimeout` (from LastTime, refreshed by
  every completion).
- **Peer** close_notify (`SEC_I_CONTEXT_EXPIRED`): reply with our close_notify unless the peer already
  sent FIN, then `shutdown(SD_SEND)` + DISCONNECTED(SD_RECEIVE). The reply also needs
  `ApplyControlToken(SCHANNEL_SHUTDOWN)` first: without it ISC/ASC generate a renegotiation
  (HelloRequest / ClientHello) instead of the close_notify (O7, fixed in C.2.6).
- **FIN without close_notify** (truncation): `shutdown(SD_SEND)` + DISCONNECTED with
  `dDisconnectError = TLS_TRUNCATED` (OnDisconnected `dResult`), only if nothing was posted before.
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
- Providers: `FindCert` opens the system store read-only, finds by subject string (CHR type of the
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
