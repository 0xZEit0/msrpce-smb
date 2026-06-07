# Authentication

There are two authentication layers in `ncacn_np`:

1. SMB session authentication.
2. DCE/RPC authentication inside the RPC bind/call stream.

They are related but not the same protocol state.

## SMB Authentication

SMB authentication happens during SMB session setup. It proves the user to the
SMB server and produces a session. When available, the provider returns a
session key that `msrpce-smb` uses for SMB signing.

Supported v1 SMB auth:

- NTLM through the external `sspi` crate.
- Kerberos through system GSSAPI.

The SMB layer opens `IPC$` and then creates a named-pipe handle such as
`svcctl` or `wkssvc`.

## DCE/RPC Authentication

DCE/RPC authentication happens in the RPC PDU stream. The bind PDU includes a
security trailer and auth token when RPC auth is enabled. Windows may require
this on some endpoints or operations even when SMB is already authenticated.

Supported v1 RPC auth levels:

- `AuthLevel::None`.
- `AuthLevel::Connect`.

Supported v1 RPC auth types:

- NTLM through the external `sspi` crate.
- Kerberos through system GSSAPI.

Unsupported v1 RPC auth levels:

- `AuthLevel::PacketIntegrity`.
- `AuthLevel::PacketPrivacy`.

Those levels require provider-backed signing or sealing of RPC fragments. The
current v1 rejects them explicitly instead of sending incorrect packets.

## NTLM Strategy

NTLM is delegated to the `sspi` crate. The project does not implement NTLM
crypto directly.

High-level NTLM:

```rust
let client = NcacnNpClient::builder()
    .host("192.168.122.10")
    .server("DC01")
    .pipe("svcctl")
    .ntlm("LAB", "Administrator", "password")
    .rpc_auth(RpcAuth::NtlmConnect)
    .bind(interface)?;
```

This uses NTLM for SMB session setup and NTLM for DCE/RPC Connect auth.

## Kerberos Strategy

Kerberos is delegated to system GSSAPI. The project does not:

- contact the KDC directly.
- request TGTs or TGSs.
- parse ccache files.
- implement Kerberos crypto.

The process environment must point GSSAPI at usable Kerberos configuration and
credentials:

```sh
export KRB5_CONFIG=/home/lika/Documents/repo/rust/msrpce-krb5.conf
export KRB5CCNAME=FILE:/home/lika/Documents/repo/rust/Administrator.ccache
```

High-level Kerberos:

```rust
let client = NcacnNpClient::builder()
    .host("192.168.122.10")
    .server("dc01.lab.local")
    .pipe("svcctl")
    .kerberos()
    .rpc_auth(RpcAuth::KerberosConnect)
    .rpc_auth_target("host/dc01.lab.local")
    .bind(interface)?;
```

Use FQDNs for Kerberos. In the current lab, `dc01.lab.local` and
`host/dc01.lab.local` are the validated values.

## `RpcAuth` Matrix

| SMB auth | RPC auth | Use case |
| --- | --- | --- |
| NTLM | `RpcAuth::None` | Authenticated SMB session, no RPC security trailer |
| NTLM | `RpcAuth::NtlmConnect` | Endpoint requires NTLM RPC Connect |
| Kerberos | `RpcAuth::None` | Authenticated Kerberos SMB session, no RPC security trailer |
| Kerberos | `RpcAuth::KerberosConnect` | Endpoint requires Kerberos RPC Connect |

Mixing Kerberos SMB with NTLM RPC Connect, or NTLM SMB with Kerberos RPC Connect,
is rejected by the high-level builder because the v1 API keeps auth behavior
simple and explicit.

## SPNEGO/Negotiate

DCE/RPC has a wire auth type for GSS Negotiate. The project preserves wire
constants needed for decoding, but v1 does not expose SPNEGO/Negotiate as an
active backend.

Reason: v1 intentionally avoids another negotiation layer until the direct NTLM
and Kerberos paths are stable and validated.

