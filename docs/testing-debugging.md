# Testing And Debugging

This project has unit tests, integration tests, golden-wire tests, live AD
tests, examples, and clippy checks.

## Local Test Matrix

`msrpce-dcerpc`:

```sh
cd msrpce-dcerpc
cargo test
cargo test --features ntlm
cargo test --features kerberos-gssapi
cargo test --examples
cargo clippy --all-targets --features ntlm -- -D warnings
```

`msrpce-smb`:

```sh
cd msrpce-smb
cargo test --features ntlm
cargo test --features ntlm --examples
cargo test --no-default-features --features kerberos-gssapi --test high_level_rpc
cargo test --no-default-features --features kerberos-gssapi --examples
cargo clippy --all-targets --features ntlm -- -D warnings
cargo clippy --all-targets --no-default-features --features kerberos-gssapi -- -D warnings
```

`msrpce-ndr`:

```sh
cd msrpce-ndr
cargo test
cargo test --manifest-path derive/Cargo.toml
```

## Live Tests

Live tests require the AD lab. See [lab.md](lab.md).

Run NTLM:

```sh
cd msrpce-smb
cargo test --features ntlm --test live_lab -- --nocapture
```

Run Kerberos:

```sh
cd msrpce-smb
KRB5_CONFIG=/home/lika/Documents/repo/rust/msrpce-krb5.conf \
KRB5CCNAME=FILE:/home/lika/Documents/repo/rust/Administrator.ccache \
MSRPCE_LAB_SERVER=dc01.lab.local \
MSRPCE_LAB_RPC_AUTH_TARGET=host/dc01.lab.local \
cargo test --no-default-features --features kerberos-gssapi --test live_lab -- --nocapture
```

## Wire Debugging

The RPC and SMB layers expose environment toggles for wire previews:

- `MSRPCE_DEBUG_RPC_WIRE=1`
- `MSRPCE_DEBUG_SMB_WIRE=1`

These debug previews are intentionally bounded and redacted-style previews, not
full secret dumps. Do not paste real credentials, tickets, hashes, or full auth
tokens into public bug reports.

Example:

```sh
MSRPCE_DEBUG_RPC_WIRE=1 \
MSRPCE_DEBUG_SMB_WIRE=1 \
cargo test --features ntlm --test live_lab live_high_level_rpc_bind_svcctl_with_ntlm_connect_auth_against_configured_lab -- --nocapture
```

## What To Check First

For connection failures:

1. Is the VM running?
2. Does `ping 192.168.122.10` work?
3. Does TCP 445 accept connections?
4. Are `.env` values loaded for examples/tests?
5. For Kerberos, does `klist` show a valid TGT?
6. For Kerberos, are `server` and `rpc_auth_target` FQDN/SPN values?

For RPC bind failures:

1. Is the pipe name correct?
2. Is the interface UUID correct?
3. Is the major/minor version correct?
4. Does the endpoint accept RPC auth Connect?
5. Are you using `svcctl` for RPC Connect validation?

For call failures:

1. Does bind succeed first?
2. Is the opnum valid for that interface?
3. Is the request stub correctly encoded?
4. Does the server return a DCE/RPC fault?
5. Does the response contain an application-level error code instead of a
   transport error?

