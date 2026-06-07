# High-Level API

The high-level API is `msrpce_smb::NcacnNpClient`. It is the recommended entry
point for v1 because it assembles the full named-pipe RPC stack:

1. TCP connection to port 445.
2. SMB negotiate.
3. SMB session setup.
4. Optional SMB signing.
5. `IPC$` tree connect.
6. Named-pipe open.
7. DCE/RPC bind.
8. Optional RPC `auth_level=Connect`.
9. Raw or typed RPC calls.

## NTLM With RPC Connect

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

let stub = client.call_raw(0, &[])?;
let _ = stub;
Ok(())
}
```

Use this when you have username/password credentials and the endpoint expects
RPC-level authentication.

## Kerberos With RPC Connect

Kerberos uses the system GSSAPI provider. The library does not acquire tickets.
Prepare the environment before running the program:

```sh
export KRB5_CONFIG=/path/to/msrpce-krb5.conf
export KRB5CCNAME=FILE:/path/to/Administrator.ccache
```

Then bind:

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
    .server("dc01.lab.local")
    .pipe("svcctl")
    .kerberos()
    .rpc_auth(RpcAuth::KerberosConnect)
    .rpc_auth_target("host/dc01.lab.local")
    .bind(svcctl)?;

let stub = client.call_raw(0, &[])?;
let _ = stub;
Ok(())
}
```

Use a fully qualified server name for Kerberos when possible. The SPN used by
RPC auth must match what the KDC can issue, for example
`host/dc01.lab.local`.

## SMB Auth But No RPC Auth

Some endpoints accept an unauthenticated RPC bind over an authenticated SMB
session. In that case, keep `RpcAuth::None`:

```rust
use msrpce_dcerpc::InterfaceId;
use msrpce_smb::{NcacnNpClient, RpcAuth};
use uuid::Uuid;

fn example() -> msrpce_dcerpc::Result<()> {
let wkssvc = InterfaceId::new(
    Uuid::from_u128(0x6bffd098_a112_3610_9833_46c3f87e345a),
    1,
    0,
);

let mut client = NcacnNpClient::builder()
    .host("192.168.122.10")
    .server("DC01")
    .pipe("wkssvc")
    .ntlm("LAB", "Administrator", "password")
    .rpc_auth(RpcAuth::None)
    .bind(wkssvc)?;

let stub = client.call_raw(0, &[])?;
let _ = stub;
Ok(())
}
```

`RpcAuth::None` means no DCE/RPC security trailer is added to the bind. The SMB
session is still authenticated.

## Typed Calls

Typed calls use `msrpce-ndr`:

```rust
use msrpce_ndr::{NdrDeserialize, NdrSerialize};

#[derive(NdrSerialize)]
struct Request {
    level: u32,
}

#[derive(NdrDeserialize)]
struct Response {
    return_code: u32,
}

fn example<T>(client: &mut msrpce_smb::NcacnNpClient<T>) -> msrpce_dcerpc::Result<()>
where
    T: std::io::Read + std::io::Write,
{
let response: Response = client.call(0, &Request { level: 100 })?;
let _ = response;
Ok(())
}
```

The crate does not know whether opnum `0` means `NetrWkstaGetInfo`,
`OpenSCManagerW`, or anything else. The caller owns that interface knowledge.

## Builder Reference

Common methods:

- `host(value)`: IP address or hostname used for the TCP connection to port 445.
- `server(value)`: SMB server name used in tree connect and auth target names.
- `pipe(value)`: named pipe without `\\pipe\\`, for example `svcctl`.
- `dialects(iter)`: optional SMB dialect override.
- `signing_policy(SigningPolicy::Optional | SigningPolicy::Required)`.
- `ntlm(domain, username, password)`: SMB auth mode using NTLM.
- `kerberos()`: SMB auth mode using system GSSAPI.
- `rpc_auth(RpcAuth::None | RpcAuth::NtlmConnect | RpcAuth::KerberosConnect)`.
- `rpc_auth_target(value)`: RPC auth target for Kerberos Connect.
- `bind(interface)`: opens SMB/named pipe and binds DCE/RPC.

## Runtime Errors

Typical high-level errors:

- missing `host`, `server`, `pipe`, or auth mode.
- TCP connection refused or unreachable on port 445.
- SMB negotiate/session setup/tree connect/create failure.
- bind rejection for wrong interface UUID or version.
- presentation context rejection.
- RPC auth target missing for Kerberos Connect.
- explicit unsupported error for `PacketIntegrity` or `PacketPrivacy` if a
  custom low-level provider asks for those levels.

