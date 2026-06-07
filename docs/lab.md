# Lab Setup And Live Tests

This document describes the current AD lab expectations for live validation.

## Current Lab

Validated lab host:

- IP: `192.168.122.10`
- Kerberos FQDN: `dc01.lab.local`
- Realm: `LAB.LOCAL`
- Common RPC auth target: `host/dc01.lab.local`

The project does not read `.env` internally. `.env` is only a local convenience
for tests, examples, and shell commands.

## Required Environment Variables

NTLM examples/tests:

```sh
export MSRPCE_LAB_HOST=192.168.122.10
export MSRPCE_LAB_SERVER=DC01
export MSRPCE_LAB_DOMAIN=LAB
export MSRPCE_LAB_USERNAME=Administrator
export MSRPCE_LAB_PASSWORD='password'
```

Kerberos examples/tests:

```sh
export KRB5_CONFIG=/home/lika/Documents/repo/rust/msrpce-krb5.conf
export KRB5CCNAME=FILE:/home/lika/Documents/repo/rust/Administrator.ccache
export MSRPCE_LAB_HOST=192.168.122.10
export MSRPCE_LAB_SERVER=dc01.lab.local
export MSRPCE_LAB_RPC_AUTH_TARGET=host/dc01.lab.local
```

Check the ccache:

```sh
KRB5_CONFIG=/home/lika/Documents/repo/rust/msrpce-krb5.conf \
KRB5CCNAME=FILE:/home/lika/Documents/repo/rust/Administrator.ccache \
klist
```

Check SMB reachability:

```sh
timeout 3 bash -lc 'cat < /dev/null > /dev/tcp/192.168.122.10/445'
```

## Validated Endpoints

### `svcctl`

Used for RPC Connect validation:

- pipe: `svcctl`
- UUID: `367abb81-9844-35f1-ad32-98f038001003`
- version: `2.0`

Validated:

- SMB NTLM + RPC NTLM Connect.
- SMB Kerberos + RPC Kerberos Connect.
- high-level `NcacnNpClient` NTLM/Kerberos.

### `wkssvc`

Used for unauthenticated RPC bind and typed call tests over authenticated SMB:

- pipe: `wkssvc`
- UUID: `6bffd098-a112-3610-9833-46c3f87e345a`
- version: `1.0`

In the current lab, `wkssvc` rejects the RPC auth type used for Connect tests,
so it should not be used as the primary RPC Connect validation endpoint.

## Live Test Commands

NTLM matrix:

```sh
cd msrpce-smb
cargo test --features ntlm --test live_lab -- --nocapture
```

Expected current result:

```text
18 passed
```

Kerberos matrix:

```sh
cd msrpce-smb
KRB5_CONFIG=/home/lika/Documents/repo/rust/msrpce-krb5.conf \
KRB5CCNAME=FILE:/home/lika/Documents/repo/rust/Administrator.ccache \
MSRPCE_LAB_SERVER=dc01.lab.local \
MSRPCE_LAB_RPC_AUTH_TARGET=host/dc01.lab.local \
cargo test --no-default-features --features kerberos-gssapi --test live_lab -- --nocapture
```

Expected current result:

```text
7 passed
```

High-level NTLM example:

```sh
cd msrpce-smb
MSRPCE_LAB_PIPE=svcctl \
MSRPCE_INTERFACE_UUID=367abb81-9844-35f1-ad32-98f038001003 \
MSRPCE_INTERFACE_MAJOR=2 \
cargo run --quiet --example high_level_ntlm --features ntlm
```

High-level Kerberos example:

```sh
cd msrpce-smb
KRB5_CONFIG=/home/lika/Documents/repo/rust/msrpce-krb5.conf \
KRB5CCNAME=FILE:/home/lika/Documents/repo/rust/Administrator.ccache \
MSRPCE_LAB_SERVER=dc01.lab.local \
MSRPCE_LAB_PIPE=svcctl \
MSRPCE_LAB_RPC_AUTH_TARGET=host/dc01.lab.local \
MSRPCE_INTERFACE_UUID=367abb81-9844-35f1-ad32-98f038001003 \
MSRPCE_INTERFACE_MAJOR=2 \
cargo run --quiet --no-default-features --features kerberos-gssapi --example high_level_kerberos
```

## Common Lab Failures

### `Connection refused` or `No route to host`

The VM is not running, SMB is not listening, or the libvirt network is not
reachable. Verify:

```sh
ping -c 2 192.168.122.10
timeout 3 bash -lc 'cat < /dev/null > /dev/tcp/192.168.122.10/445'
```

### GSSAPI initial token failure

Usually Kerberos environment or SPN mismatch:

- verify `KRB5_CONFIG`.
- verify `KRB5CCNAME`.
- run `klist`.
- use `MSRPCE_LAB_SERVER=dc01.lab.local`.
- use `MSRPCE_LAB_RPC_AUTH_TARGET=host/dc01.lab.local`.

### `AuthenticationTypeNotRecognized`

The endpoint may reject RPC auth Connect. Use `svcctl` for Connect validation in
the current lab.

