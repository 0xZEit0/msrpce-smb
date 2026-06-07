# msrpce-smb

SMB2/3 named-pipe transport support for `msrpce-dcerpc`.

This crate is deliberately scoped to what MS-RPCE over `ncacn_np` needs:
negotiate, session setup, tree connect to `IPC$`, named-pipe create/read/write,
close, logoff, and SMB signing when a session key is available. It is not a
general-purpose SMB filesystem client.

## Version 1 Scope

- SMB 2.0.2, 2.1, 3.0, 3.0.2, and signing-only SMB 3.1.1 sessions.
- Named-pipe open/read/write for RPC transports.
- SMB auth with NTLM through `sspi`.
- SMB auth with Kerberos through system GSSAPI and the current credential cache.
- RPC transport adapter via `msrpce-dcerpc::NcacnNpTransport`.

SMB encryption and full filesystem behavior are out of scope for v1.

## Features

- `ntlm` or `ntlm-sspi`: enables NTLM SMB auth and NTLM RPC auth.
- `kerberos-gssapi`: enables Kerberos SMB auth and Kerberos RPC auth.
- `tracing`: enables internal tracing spans/logs.
- `live-tests`: reserved for live integration tests.

The library reads normal Kerberos environment variables through the system GSSAPI
provider. For example:

```sh
export KRB5_CONFIG=/path/to/msrpce-krb5.conf
export KRB5CCNAME=FILE:/path/to/Administrator.ccache
```

## High-Level API

Use `NcacnNpClient` when you want the crate to assemble SMB, named pipe,
`ncacn_np`, RPC bind, and optional RPC `auth_level=Connect` for you.

```rust
use msrpce_dcerpc::InterfaceId;
use msrpce_smb::{NcacnNpClient, RpcAuth};
use uuid::Uuid;

fn example() -> msrpce_dcerpc::Result<()> {
let svcctl = InterfaceId::new(
    Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003),
    2,
    0,
);

let mut client = NcacnNpClient::builder()
    .host("192.168.122.10")
    .server("DC01")
    .pipe("svcctl")
    .ntlm("LAB", "Administrator", "password")
    .rpc_auth(RpcAuth::NtlmConnect)
    .bind(svcctl)?;

let response_stub = client.call_raw(0, &[])?;
let _ = response_stub;
Ok(())
}
```

The high-level client does not hardcode RPC interfaces. Callers still provide
the `InterfaceId`, opnum, and NDR request/response structs.

## Auth Matrix

| SMB auth | RPC auth | High-level configuration |
| --- | --- | --- |
| NTLM | none | `.ntlm(...).rpc_auth(RpcAuth::None)` |
| NTLM | NTLM Connect | `.ntlm(...).rpc_auth(RpcAuth::NtlmConnect)` |
| Kerberos | none | `.kerberos().rpc_auth(RpcAuth::None)` |
| Kerberos | Kerberos Connect | `.kerberos().rpc_auth(RpcAuth::KerberosConnect).rpc_auth_target(...)` |

`PacketIntegrity` and `PacketPrivacy` are not supported in v1.

## Examples

High-level RPC `auth_level=Connect` over NTLM:

```sh
MSRPCE_LAB_HOST=192.168.122.10 \
MSRPCE_LAB_SERVER=DC01 \
MSRPCE_LAB_DOMAIN=LAB \
MSRPCE_LAB_USERNAME=Administrator \
MSRPCE_LAB_PASSWORD='password' \
MSRPCE_LAB_PIPE=svcctl \
MSRPCE_INTERFACE_UUID=367abb81-9844-35f1-ad32-98f038001003 \
MSRPCE_INTERFACE_MAJOR=2 \
cargo run --example high_level_ntlm --features ntlm
```

High-level RPC `auth_level=Connect` over Kerberos:

```sh
KRB5_CONFIG=/path/to/msrpce-krb5.conf \
KRB5CCNAME=FILE:/path/to/Administrator.ccache \
MSRPCE_LAB_HOST=192.168.122.10 \
MSRPCE_LAB_SERVER=dc01.lab.local \
MSRPCE_LAB_PIPE=svcctl \
MSRPCE_LAB_RPC_AUTH_TARGET=host/dc01.lab.local \
MSRPCE_INTERFACE_UUID=367abb81-9844-35f1-ad32-98f038001003 \
MSRPCE_INTERFACE_MAJOR=2 \
cargo run --no-default-features --features kerberos-gssapi --example high_level_kerberos
```

## Low-Level Examples

Unauthenticated RPC bind over an SMB session authenticated with NTLM:

```sh
MSRPCE_LAB_HOST=192.168.122.10 \
MSRPCE_LAB_SERVER=DC01 \
MSRPCE_LAB_DOMAIN=LAB \
MSRPCE_LAB_USERNAME=Administrator \
MSRPCE_LAB_PASSWORD='password' \
MSRPCE_LAB_PIPE=wkssvc \
MSRPCE_INTERFACE_UUID=6bffd098-a112-3610-9833-46c3f87e345a \
MSRPCE_INTERFACE_MAJOR=1 \
cargo run --example generic_rpc_bind --features ntlm
```

RPC `auth_level=Connect` over NTLM. Use an endpoint that accepts RPC-level
authentication, for example `svcctl`:

```sh
MSRPCE_LAB_HOST=192.168.122.10 \
MSRPCE_LAB_SERVER=DC01 \
MSRPCE_LAB_DOMAIN=LAB \
MSRPCE_LAB_USERNAME=Administrator \
MSRPCE_LAB_PASSWORD='password' \
MSRPCE_LAB_PIPE=svcctl \
MSRPCE_LAB_RPC_AUTH_TARGET=host/dc01.lab.local \
MSRPCE_INTERFACE_UUID=367abb81-9844-35f1-ad32-98f038001003 \
MSRPCE_INTERFACE_MAJOR=2 \
cargo run --example rpc_connect_ntlm --features ntlm
```

RPC `auth_level=Connect` over Kerberos. Use an endpoint that accepts RPC-level
authentication, for example `svcctl`:

```sh
KRB5_CONFIG=/path/to/msrpce-krb5.conf \
KRB5CCNAME=FILE:/path/to/Administrator.ccache \
MSRPCE_LAB_HOST=192.168.122.10 \
MSRPCE_LAB_SERVER=dc01.lab.local \
MSRPCE_LAB_PIPE=svcctl \
MSRPCE_LAB_RPC_AUTH_TARGET=host/dc01.lab.local \
MSRPCE_INTERFACE_UUID=367abb81-9844-35f1-ad32-98f038001003 \
MSRPCE_INTERFACE_MAJOR=2 \
cargo run --no-default-features --features kerberos-gssapi --example rpc_connect_kerberos
```

## More Documentation

- [Architecture](docs/architecture.md)
- [High-Level API](docs/high-level-api.md)
- [API Reference](docs/api-reference.md)
- [Protocol Reference](docs/protocol-reference.md)
- [Authentication](docs/authentication.md)
- [Lab Setup and Live Tests](docs/lab.md)
- [Testing and Debugging](docs/testing-debugging.md)
