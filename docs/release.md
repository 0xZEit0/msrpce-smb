# msrpce-smb Release Checklist

This document tracks what must be true before publishing or tagging
`msrpce-smb` independently.

## V1 Functional Scope

The `msrpce-smb` v1 release is ready when the following are true:

- high-level `NcacnNpClient` exists.
- high-level NTLM and Kerberos examples run against the lab.
- low-level SMB named-pipe APIs remain available.
- SMB auth NTLM/Kerberos is documented.
- RPC auth `None` and `Connect` usage through `NcacnNpClient` is documented.
- `PacketIntegrity` and `PacketPrivacy` are documented as unsupported.
- the crate does not pretend to implement SPNEGO/Negotiate as an active backend.
- the crate does not reimplement Kerberos, NTLM, ccache parsing, or KDC
  communication.

## Metadata Checklist

For `msrpce-smb`:

- `description`.
- `license`.
- `repository`.
- `keywords`.
- `categories`.
- README path or package readme.
- correct version.
- no accidental dev-only files in package output.

Commands:

```sh
cd msrpce-smb
cargo package --list
```

If publishing to crates.io:

```sh
cd ../msrpce-dcerpc
cargo publish

cd ../msrpce-smb
cargo publish --dry-run
```

`msrpce-smb` depends on `msrpce-dcerpc = 0.1.0`. Cargo ignores local `path`
dependencies for publication verification, so `msrpce-dcerpc` must exist on
crates.io before `msrpce-smb` can pass `cargo publish --dry-run`.

## Versioning Decision

Current crate version is `0.1.0`. Before release, decide whether this crate is:

- an internal v1 milestone tag while the crate remains `0.1.0`.
- a public crates.io `1.0.0`.
- a public crates.io `0.x` preview.

Recommended conservative option: tag the validated scope first, then publish
only after metadata and names are final.

## Compatibility Policy

Stable within v1:

- `NcacnNpClient` high-level shape.
- `RpcAuth::None`.
- `RpcAuth::NtlmConnect`.
- `RpcAuth::KerberosConnect`.
- `SmbNamedPipeClient`.
- `SmbNamedPipe`.
- `Smb2Transport`.
- high-level `call_raw` and `call<Req, Resp>` forwarding.

Expected post-v1 expansion:

- RPC `PacketIntegrity`.
- RPC `PacketPrivacy`.
- SPNEGO/Negotiate.
- SMB encryption.

Those additions may require new provider traits or feature flags, but should not
break the v1 `None`/`Connect` path without a major version decision.
