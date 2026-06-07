# API Reference

This is a practical reference for the public API shape used by the v1 stack.
Use rustdoc for exact trait bounds and signatures.

## `msrpce_smb::NcacnNpClient`

High-level RPC client over SMB named pipes.

```rust
let mut client = NcacnNpClient::builder()
    .host("192.168.122.10")
    .server("DC01")
    .pipe("svcctl")
    .ntlm("LAB", "Administrator", "password")
    .rpc_auth(RpcAuth::NtlmConnect)
    .bind(interface)?;
```

Methods:

- `builder()`: creates `NcacnNpClientBuilder`.
- `call_raw(opnum, request_stub)`: sends raw NDR stub bytes.
- `call<Req, Resp>(opnum, request)`: typed NDR call.
- `rpc_client()`: returns the wrapped low-level `RpcClient`.
- `rpc_client_mut()`: mutable access to the wrapped low-level `RpcClient`.
- `into_rpc_client()`: consumes the wrapper and returns the low-level client.

## `msrpce_smb::NcacnNpClientBuilder`

Builder methods:

- `host(value)`: TCP host used for port 445.
- `server(value)`: SMB server name.
- `pipe(value)`: pipe name without `\\pipe\\`.
- `dialects(iter)`: SMB dialect candidates.
- `signing_policy(policy)`: optional or required SMB signing.
- `ntlm(domain, username, password)`: SMB NTLM mode.
- `kerberos()`: SMB Kerberos/GSSAPI mode.
- `rpc_auth(mode)`: selects DCE/RPC auth behavior.
- `rpc_auth_target(value)`: target used by Kerberos RPC auth.
- `bind(interface)`: connects, opens the pipe, and binds RPC.

Validation happens before network I/O for missing required fields.

## `msrpce_smb::RpcAuth`

```rust
pub enum RpcAuth {
    None,
    NtlmConnect,
    KerberosConnect,
}
```

- `None`: authenticated SMB session but no RPC auth security trailer.
- `NtlmConnect`: DCE/RPC NTLM Connect auth.
- `KerberosConnect`: DCE/RPC Kerberos Connect auth.

## `msrpce_smb::SmbNamedPipeClient`

Lower-level named-pipe opener. Use this when you need control before RPC bind.

```rust
let pipe = SmbNamedPipeClient::builder()
    .host("192.168.122.10")
    .server("DC01")
    .domain("LAB")
    .username("Administrator")
    .password("password")
    .pipe("svcctl")
    .connect_ntlm()?;
```

Kerberos:

```rust
let pipe = SmbNamedPipeClient::builder()
    .host("192.168.122.10")
    .server("dc01.lab.local")
    .pipe("svcctl")
    .connect_kerberos()?;
```

## Related `msrpce-dcerpc` Types

The high-level API accepts and exposes a few `msrpce-dcerpc` types because
`msrpce-smb` builds the named-pipe transport for that RPC client.

Important related types:

- `msrpce_dcerpc::InterfaceId`: interface UUID and version passed to
  `NcacnNpClientBuilder::bind`.
- `msrpce_dcerpc::RpcClient`: low-level bound client returned by
  `NcacnNpClient::into_rpc_client`.
- `msrpce_dcerpc::NcacnNpTransport`: low-level RPC transport over
  `SmbNamedPipe`.

For direct DCE/RPC PDU work, use `msrpce-dcerpc` directly.

## Related `msrpce-ndr` Traits

Typed calls use `msrpce-ndr` traits:

- `NdrSerialize`.
- `NdrDeserialize`.

The full NDR API is documented by `msrpce-ndr`, not by this crate.
