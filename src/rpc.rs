use std::io::{Read, Write};
#[cfg(any(feature = "ntlm-sspi", feature = "kerberos-gssapi"))]
use std::net::TcpStream;

#[cfg(feature = "kerberos-gssapi")]
use msrpce_dcerpc::GssapiKerberosRpcAuthProvider;
#[cfg(feature = "ntlm-sspi")]
use msrpce_dcerpc::NtlmRpcAuthProvider;
use msrpce_dcerpc::{
    AuthLevel, InterfaceId, NcacnNpTransport, PresentationContext, RpcClient, TransferSyntax,
};
use msrpce_ndr::{NdrDeserialize, NdrSerialize};

use crate::{Dialect, SigningPolicy, SmbNamedPipe, SmbNamedPipeClient};

pub type RpcResult<T> = msrpce_dcerpc::Result<T>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcAuth {
    None,
    NtlmConnect,
    KerberosConnect,
}

pub struct NcacnNpClient<T> {
    inner: RpcClient<NcacnNpTransport<SmbNamedPipe<T>>>,
}

impl<T> NcacnNpClient<T> {
    pub fn new(inner: RpcClient<NcacnNpTransport<SmbNamedPipe<T>>>) -> Self {
        Self { inner }
    }

    pub fn rpc_client(&self) -> &RpcClient<NcacnNpTransport<SmbNamedPipe<T>>> {
        &self.inner
    }

    pub fn rpc_client_mut(&mut self) -> &mut RpcClient<NcacnNpTransport<SmbNamedPipe<T>>> {
        &mut self.inner
    }

    pub fn into_rpc_client(self) -> RpcClient<NcacnNpTransport<SmbNamedPipe<T>>> {
        self.inner
    }
}

impl<T: Read + Write> NcacnNpClient<T> {
    pub fn call_raw(&mut self, opnum: u16, request_stub: &[u8]) -> RpcResult<Vec<u8>> {
        self.inner.call_raw(opnum, request_stub)
    }

    pub fn call<Req, Resp>(&mut self, opnum: u16, request: &Req) -> RpcResult<Resp>
    where
        Req: NdrSerialize,
        Resp: NdrDeserialize,
    {
        self.inner.call(opnum, request)
    }
}

#[cfg(any(feature = "ntlm-sspi", feature = "kerberos-gssapi"))]
impl NcacnNpClient<TcpStream> {
    pub fn builder() -> NcacnNpClientBuilder {
        NcacnNpClientBuilder::default()
    }
}

#[derive(Debug, Clone)]
enum SmbAuthMode {
    #[cfg(feature = "ntlm-sspi")]
    Ntlm {
        domain: String,
        username: String,
        password: String,
    },
    #[cfg(feature = "kerberos-gssapi")]
    Kerberos,
}

#[derive(Debug, Clone)]
pub struct NcacnNpClientBuilder {
    host: Option<String>,
    server: Option<String>,
    pipe: Option<String>,
    dialects: Vec<Dialect>,
    signing_policy: SigningPolicy,
    smb_auth: Option<SmbAuthMode>,
    rpc_auth: RpcAuth,
    rpc_auth_target: Option<String>,
}

impl Default for NcacnNpClientBuilder {
    fn default() -> Self {
        Self {
            host: None,
            server: None,
            pipe: None,
            dialects: vec![
                Dialect::Smb202,
                Dialect::Smb210,
                Dialect::Smb300,
                Dialect::Smb302,
            ],
            signing_policy: SigningPolicy::Optional,
            smb_auth: None,
            rpc_auth: RpcAuth::None,
            rpc_auth_target: None,
        }
    }
}

impl NcacnNpClientBuilder {
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn server(mut self, server: impl Into<String>) -> Self {
        self.server = Some(server.into());
        self
    }

    pub fn pipe(mut self, pipe: impl Into<String>) -> Self {
        self.pipe = Some(pipe.into());
        self
    }

    pub fn dialects<I>(mut self, dialects: I) -> Self
    where
        I: IntoIterator<Item = Dialect>,
    {
        self.dialects = dialects.into_iter().collect();
        self
    }

    pub fn signing_policy(mut self, signing_policy: SigningPolicy) -> Self {
        self.signing_policy = signing_policy;
        self
    }

    pub fn rpc_auth(mut self, rpc_auth: RpcAuth) -> Self {
        self.rpc_auth = rpc_auth;
        self
    }

    pub fn rpc_auth_target(mut self, target: impl Into<String>) -> Self {
        self.rpc_auth_target = Some(target.into());
        self
    }

    #[cfg(feature = "ntlm-sspi")]
    pub fn ntlm(
        mut self,
        domain: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.smb_auth = Some(SmbAuthMode::Ntlm {
            domain: domain.into(),
            username: username.into(),
            password: password.into(),
        });
        self
    }

    #[cfg(feature = "kerberos-gssapi")]
    pub fn kerberos(mut self) -> Self {
        self.smb_auth = Some(SmbAuthMode::Kerberos);
        self
    }

    #[cfg(any(feature = "ntlm-sspi", feature = "kerberos-gssapi"))]
    pub fn bind(self, interface: InterfaceId) -> RpcResult<NcacnNpClient<TcpStream>> {
        self.validate_for_bind()?;

        let pipe = match self.smb_auth.as_ref() {
            #[cfg(feature = "ntlm-sspi")]
            Some(SmbAuthMode::Ntlm {
                domain,
                username,
                password,
            }) => self
                .smb_builder()
                .domain(domain.clone())
                .username(username.clone())
                .password(password.clone())
                .connect_ntlm()
                .map_err(smb_to_rpc_error)?,
            #[cfg(feature = "kerberos-gssapi")]
            Some(SmbAuthMode::Kerberos) => self
                .smb_builder()
                .connect_kerberos()
                .map_err(smb_to_rpc_error)?,
            None => {
                return Err(msrpce_dcerpc::Error::Transport(
                    "ncacn_np high-level client requires SMB auth; call ntlm(...) or kerberos()"
                        .to_string(),
                ));
            }
        };

        let rpc_transport = NcacnNpTransport::new(pipe);
        let rpc_client = match self.rpc_auth {
            RpcAuth::None => RpcClient::bind(rpc_transport, interface)?,
            RpcAuth::NtlmConnect => self.bind_ntlm_connect(rpc_transport, interface)?,
            RpcAuth::KerberosConnect => self.bind_kerberos_connect(rpc_transport, interface)?,
        };

        Ok(NcacnNpClient::new(rpc_client))
    }

    #[cfg(any(feature = "ntlm-sspi", feature = "kerberos-gssapi"))]
    fn validate_for_bind(&self) -> RpcResult<()> {
        if self.smb_auth.is_none() {
            return Err(msrpce_dcerpc::Error::Transport(
                "ncacn_np high-level client requires SMB auth; call ntlm(...) or kerberos()"
                    .to_string(),
            ));
        }
        required(&self.host, "ncacn_np high-level client requires a host")?;
        required(&self.server, "ncacn_np high-level client requires a server")?;
        required(&self.pipe, "ncacn_np high-level client requires a pipe")?;
        if self.dialects.is_empty() {
            return Err(msrpce_dcerpc::Error::Transport(
                "ncacn_np high-level client requires at least one SMB dialect".to_string(),
            ));
        }
        match self.rpc_auth {
            RpcAuth::None => Ok(()),
            RpcAuth::NtlmConnect => {
                #[cfg(feature = "ntlm-sspi")]
                {
                    if matches!(self.smb_auth, Some(SmbAuthMode::Ntlm { .. })) {
                        Ok(())
                    } else {
                        Err(msrpce_dcerpc::Error::Auth(
                            "RPC NTLM Connect requires SMB NTLM credentials".to_string(),
                        ))
                    }
                }
                #[cfg(not(feature = "ntlm-sspi"))]
                {
                    Err(msrpce_dcerpc::Error::Auth(
                        "RPC NTLM Connect requires the ntlm feature".to_string(),
                    ))
                }
            }
            RpcAuth::KerberosConnect => {
                #[cfg(feature = "kerberos-gssapi")]
                {
                    if !matches!(self.smb_auth, Some(SmbAuthMode::Kerberos)) {
                        return Err(msrpce_dcerpc::Error::Auth(
                            "RPC Kerberos Connect requires SMB Kerberos auth".to_string(),
                        ));
                    }
                    required(
                        &self.rpc_auth_target,
                        "RPC Kerberos Connect requires an RPC auth target such as host/dc01.lab.local",
                    )?;
                    Ok(())
                }
                #[cfg(not(feature = "kerberos-gssapi"))]
                {
                    Err(msrpce_dcerpc::Error::Auth(
                        "RPC Kerberos Connect requires the kerberos-gssapi feature".to_string(),
                    ))
                }
            }
        }
    }

    #[cfg(any(feature = "ntlm-sspi", feature = "kerberos-gssapi"))]
    fn smb_builder(&self) -> crate::SmbNamedPipeClientBuilder {
        let mut builder = SmbNamedPipeClient::builder()
            .dialects(self.dialects.clone())
            .signing_policy(self.signing_policy);
        if let Some(host) = &self.host {
            builder = builder.host(host.clone());
        }
        if let Some(server) = &self.server {
            builder = builder.server(server.clone());
        }
        if let Some(pipe) = &self.pipe {
            builder = builder.pipe(pipe.clone());
        }
        builder
    }

    #[cfg(feature = "ntlm-sspi")]
    fn bind_ntlm_connect(
        &self,
        rpc_transport: NcacnNpTransport<SmbNamedPipe<TcpStream>>,
        interface: InterfaceId,
    ) -> RpcResult<RpcClient<NcacnNpTransport<SmbNamedPipe<TcpStream>>>> {
        let Some(SmbAuthMode::Ntlm {
            domain,
            username,
            password,
        }) = self.smb_auth.as_ref()
        else {
            return Err(msrpce_dcerpc::Error::Auth(
                "RPC NTLM Connect requires SMB NTLM credentials".to_string(),
            ));
        };
        let auth = NtlmRpcAuthProvider::new(domain, username, password)?
            .with_auth_level(AuthLevel::Connect);
        RpcClient::bind_with_auth_provider(
            rpc_transport,
            presentation_contexts(interface),
            self.rpc_auth_target.as_deref().unwrap_or(""),
            auth,
        )
    }

    #[cfg(not(feature = "ntlm-sspi"))]
    fn bind_ntlm_connect(
        &self,
        _rpc_transport: NcacnNpTransport<SmbNamedPipe<TcpStream>>,
        _interface: InterfaceId,
    ) -> RpcResult<RpcClient<NcacnNpTransport<SmbNamedPipe<TcpStream>>>> {
        Err(msrpce_dcerpc::Error::Auth(
            "RPC NTLM Connect requires the ntlm feature".to_string(),
        ))
    }

    #[cfg(feature = "kerberos-gssapi")]
    fn bind_kerberos_connect(
        &self,
        rpc_transport: NcacnNpTransport<SmbNamedPipe<TcpStream>>,
        interface: InterfaceId,
    ) -> RpcResult<RpcClient<NcacnNpTransport<SmbNamedPipe<TcpStream>>>> {
        let Some(SmbAuthMode::Kerberos) = self.smb_auth.as_ref() else {
            return Err(msrpce_dcerpc::Error::Auth(
                "RPC Kerberos Connect requires SMB Kerberos auth".to_string(),
            ));
        };
        let target = self.rpc_auth_target.as_deref().ok_or_else(|| {
            msrpce_dcerpc::Error::Auth(
                "RPC Kerberos Connect requires an RPC auth target such as host/dc01.lab.local"
                    .to_string(),
            )
        })?;
        let auth = GssapiKerberosRpcAuthProvider::new()?.with_auth_level(AuthLevel::Connect);
        RpcClient::bind_with_auth_provider(
            rpc_transport,
            presentation_contexts(interface),
            target,
            auth,
        )
    }

    #[cfg(not(feature = "kerberos-gssapi"))]
    fn bind_kerberos_connect(
        &self,
        _rpc_transport: NcacnNpTransport<SmbNamedPipe<TcpStream>>,
        _interface: InterfaceId,
    ) -> RpcResult<RpcClient<NcacnNpTransport<SmbNamedPipe<TcpStream>>>> {
        Err(msrpce_dcerpc::Error::Auth(
            "RPC Kerberos Connect requires the kerberos-gssapi feature".to_string(),
        ))
    }
}

fn presentation_contexts(interface: InterfaceId) -> Vec<PresentationContext> {
    vec![PresentationContext::new(
        0,
        interface.syntax_id(),
        vec![TransferSyntax::Ndr32],
    )]
}

fn smb_to_rpc_error(err: crate::Error) -> msrpce_dcerpc::Error {
    msrpce_dcerpc::Error::Transport(err.to_string())
}

fn required<'a>(value: &'a Option<String>, message: &'static str) -> RpcResult<&'a str> {
    value
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| msrpce_dcerpc::Error::Transport(message.to_string()))
}
