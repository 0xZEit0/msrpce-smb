# Protocol Reference

This document summarizes the protocol pieces implemented by the project.

## Transport Sequence For `ncacn_np`

The normal high-level flow is:

```text
TCP connect to server:445
SMB2 NEGOTIATE
SMB2 SESSION_SETUP
SMB signing key setup if available
SMB2 TREE_CONNECT to \\server\IPC$
SMB2 CREATE \pipe\name
DCE/RPC BIND
optional DCE/RPC AUTH3
DCE/RPC REQUEST
DCE/RPC RESPONSE or FAULT
SMB2 CLOSE
SMB2 TREE_DISCONNECT
SMB2 LOGOFF
```

## SMB Scope

Implemented for v1:

- direct TCP NetBIOS-style framing.
- SMB2 header encode/decode.
- SMB2 negotiate request/response.
- SMB 3.1.1 preauth context handling for signing-only sessions.
- SMB session setup token loop.
- session signing key setup.
- packet signing and signature verification.
- tree connect/disconnect.
- named-pipe create.
- named-pipe read/write.
- named-pipe ioctl transceive.
- close and logoff.

Not implemented for v1:

- SMB encryption.
- general filesystem operations outside named pipes.
- directory enumeration.
- file upload/download semantics.

## DCE/RPC PDU Scope

Implemented for v1:

- common PDU header.
- request PDU.
- response PDU.
- fault PDU.
- bind PDU.
- bind ack PDU.
- bind nak PDU.
- auth3 PDU.
- security trailer encode/decode.
- presentation context list encode/decode.
- presentation result handling.
- request fragmentation.
- response reassembly.
- DCE/RPC fault status display.

## Bind Flow

Unauthenticated RPC bind:

```text
client -> BIND with presentation context
server -> BIND_ACK or BIND_NAK
client stores accepted context id
```

RPC Connect auth bind:

```text
client auth provider creates initial token
client -> BIND + security trailer + auth token
server -> BIND_ACK + optional auth challenge
client auth provider processes challenge
client -> optional AUTH3 + final token
client stores accepted context id and auth provider
```

For v1, RPC auth only protects the connection setup level. It does not sign or
seal every request/response fragment.

## Request Flow

Raw call:

```text
caller provides opnum and request stub bytes
RpcClient builds request PDU
RpcClient fragments if request exceeds negotiated transmit size
transport sends fragment(s)
transport receives response fragment(s)
RpcClient reassembles response
caller receives response stub bytes
```

Typed call:

```text
Req implements NdrSerialize
RpcClient serializes Req into stub bytes
raw call flow runs
Resp implements NdrDeserialize
RpcClient deserializes response stub into Resp
```

## Presentation Contexts

A presentation context maps:

- context id.
- abstract syntax: interface UUID and version.
- transfer syntaxes: usually NDR32 for v1 examples.

Servers can accept or reject each proposed context. The client selects the first
accepted context and reports clear errors for provider/user rejection.

## Auth Levels

Wire values preserved by the project:

- `None = 0`.
- `Connect = 2`.
- `PacketIntegrity = 5`.
- `PacketPrivacy = 6`.

Supported in v1:

- `None`.
- `Connect`.

Rejected in v1:

- `PacketIntegrity`.
- `PacketPrivacy`.

## Auth Types

Wire values recognized by the project:

- `None = 0`.
- `GssNegotiate = 9`.
- `WinNt = 10`.
- `GssKerberos = 16`.

Active v1 providers:

- `WinNt` for NTLM Connect.
- `GssKerberos` for Kerberos Connect.

`GssNegotiate` is kept as a wire constant, not as an active SPNEGO backend.

## Validated Lab Interfaces

`svcctl`:

- pipe: `svcctl`.
- UUID: `367abb81-9844-35f1-ad32-98f038001003`.
- version: `2.0`.
- used for RPC Connect auth validation.

`wkssvc`:

- pipe: `wkssvc`.
- UUID: `6bffd098-a112-3610-9833-46c3f87e345a`.
- version: `1.0`.
- used for unauthenticated RPC bind and typed call validation over authenticated
  SMB.

