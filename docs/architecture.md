# Architecture

This project implements a layered MS-RPCE client stack. Each crate owns one
protocol boundary and avoids leaking unrelated responsibilities upward.

## Layer Model

```text
Caller interface code
  |
  | InterfaceId, opnum, NDR request/response structs
  v
msrpce-smb::NcacnNpClient          high-level convenience API
  |
  | wraps
  v
msrpce-dcerpc::RpcClient           DCE/RPC bind/call/auth state
  |
  | uses RpcTransport
  v
msrpce-dcerpc::NcacnNpTransport    DCE/RPC over named-pipe IO
  |
  | uses NamedPipe
  v
msrpce-smb::SmbNamedPipe           SMB pipe read/write/ioctl
  |
  v
Windows/AD SMB server
```

## Crate Responsibilities

### `msrpce-ndr`

Owns binary NDR payload encoding and decoding:

- `NdrSerialize`.
- `NdrDeserialize`.
- NDR32 and NDR64 transfer syntax handling.
- DREP handling.
- arrays, strings, pointers, unions, and common IDL-shaped data.

It does not know about SMB, DCE/RPC PDUs, auth trailers, bind negotiation, or
named pipes.

### `msrpce-dcerpc`

Owns generic connection-oriented DCE/RPC:

- common PDU headers.
- bind, bind ack, bind nak, auth3.
- presentation contexts.
- transfer syntax negotiation.
- request/response/fault PDUs.
- request fragmentation.
- response reassembly.
- `RpcTransport`.
- `RpcClient::call_raw`.
- `RpcClient::call<Req, Resp>`.
- RPC auth provider boundary.
- RPC auth `None` and `Connect`.

It does not open SMB connections. It does not contain interface clients.

### `msrpce-smb`

Owns SMB2/3 and `ncacn_np`:

- direct TCP framing.
- SMB negotiate.
- SMB session setup.
- SMB signing.
- `IPC$` tree connect.
- named-pipe create/read/write/ioctl/close.
- `SmbNamedPipeClient`.
- high-level `NcacnNpClient`.

`NcacnNpClient` is high-level because it intentionally combines SMB and RPC for
the common Windows named-pipe workflow.

## Why Interfaces Are Not Hardcoded

The project goal is a generic MS-RPCE client library. Built-in LSARPC, SAMR,
SVCCTL, SRVSVC, or WKSSVC clients would create a different layer:

- endpoint-specific request/response types.
- semantic helper methods.
- Windows API behavior and status mapping.
- version-specific IDL handling.

Those are valuable, but they belong in downstream crates or user code. The core
crates provide the transport, bind, auth, and NDR tools needed to implement
them.

## High-Level vs Low-Level API

Use the high-level API for normal `ncacn_np` clients:

```rust
let mut client = NcacnNpClient::builder()
    .host("192.168.122.10")
    .server("DC01")
    .pipe("svcctl")
    .ntlm("LAB", "Administrator", "password")
    .rpc_auth(RpcAuth::NtlmConnect)
    .bind(interface)?;
```

Use the low-level API when you need custom transport setup, custom auth
providers, multiple presentation contexts, or protocol tests:

```rust
let pipe = SmbNamedPipeClient::builder()
    .host("192.168.122.10")
    .server("DC01")
    .pipe("svcctl")
    .domain("LAB")
    .username("Administrator")
    .password("password")
    .connect_ntlm()?;

let rpc_transport = NcacnNpTransport::new(pipe);
let client = RpcClient::bind(rpc_transport, interface)?;
```

## Error Boundaries

At the low level:

- SMB functions return `msrpce_smb::Error`.
- RPC functions return `msrpce_dcerpc::Error`.
- NDR functions return `msrpce_ndr::NdrError`.

At the high level, `NcacnNpClient::bind` returns `msrpce_dcerpc::Error` because
the final product is a bound RPC client. SMB connection failures are mapped into
RPC transport errors with the SMB error text preserved.

