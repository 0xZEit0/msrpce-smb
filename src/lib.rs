//! SMB2/3 named-pipe client building blocks for MS-RPCE transports.
//!
//! The crate is intentionally scoped to the SMB client features needed to open
//! and use named pipes for MS-RPCE. It is not a general-purpose SMB filesystem
//! client.
//!
//! Supported dialects for v1 are SMB 2.0.2, 2.1, 3.0, 3.0.2, and SMB 3.1.1
//! signing-only sessions. SMB 3.1.1 encryption requirements are rejected with
//! an explicit unsupported error.
//!
//! Cleanup is explicit: `SmbNamedPipe::close()` closes only the named-pipe
//! handle, while `SmbNamedPipe::shutdown()` closes the pipe, disconnects the
//! `IPC$` tree, and logs off the SMB session.

pub mod debug;

mod client;
mod error;
mod named_pipe;
mod negotiate;
mod pipe;
mod rpc;
mod session;
mod transport;
mod tree;
mod wire;

pub use client::{SigningPolicy, SmbNamedPipeClient, SmbNamedPipeClientBuilder};
pub use error::{Error, NtStatus, Result};
pub use named_pipe::SmbNamedPipe;
pub use negotiate::{NegotiateContext, NegotiateContextType, NegotiateRequest, NegotiateResponse};
pub use pipe::{
    CloseRequest, CloseResponse, CreateDisposition, CreateOptions, CreateRequest, CreateResponse,
    FileAccessMask, FileAttributes, FileId, ImpersonationLevel, IoctlRequest, IoctlResponse,
    ReadRequest, ReadResponse, ShareAccess, WriteRequest, WriteResponse,
};
pub use rpc::{NcacnNpClient, NcacnNpClientBuilder, RpcAuth, RpcResult};
#[cfg(feature = "kerberos-gssapi")]
pub use session::GssapiKerberosAuthProvider;
#[cfg(feature = "ntlm-sspi")]
pub use session::NtlmAuthProvider;
pub use session::{
    RawTokenAuthProvider, SessionSetupRequest, SessionSetupResponse, SmbAuthProvider,
};
pub use transport::Smb2Transport;
pub use tree::{
    LogoffRequest, LogoffResponse, TreeConnectRequest, TreeConnectResponse, TreeDisconnectRequest,
    TreeDisconnectResponse,
};
pub use wire::{Command, Dialect, NetBiosFrame, Smb2Header, Smb2Packet};
