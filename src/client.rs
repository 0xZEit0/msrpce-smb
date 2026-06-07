use std::io::{Read, Write};
#[cfg(any(feature = "ntlm-sspi", feature = "kerberos-gssapi"))]
use std::net::TcpStream;

#[cfg(feature = "kerberos-gssapi")]
use crate::GssapiKerberosAuthProvider;
#[cfg(feature = "ntlm-sspi")]
use crate::NtlmAuthProvider;
use crate::{Dialect, Error, Result, Smb2Transport, SmbAuthProvider, SmbNamedPipe};

pub struct SmbNamedPipeClient;

impl SmbNamedPipeClient {
    pub fn builder() -> SmbNamedPipeClientBuilder {
        SmbNamedPipeClientBuilder::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningPolicy {
    Optional,
    Required,
}

#[derive(Debug, Clone)]
pub struct SmbNamedPipeClientBuilder {
    host: Option<String>,
    server: Option<String>,
    domain: Option<String>,
    username: Option<String>,
    password: Option<String>,
    pipe: Option<String>,
    dialects: Vec<Dialect>,
    signing_policy: SigningPolicy,
}

impl Default for SmbNamedPipeClientBuilder {
    fn default() -> Self {
        Self {
            host: None,
            server: None,
            domain: None,
            username: None,
            password: None,
            pipe: None,
            dialects: vec![
                Dialect::Smb202,
                Dialect::Smb210,
                Dialect::Smb300,
                Dialect::Smb302,
            ],
            signing_policy: SigningPolicy::Optional,
        }
    }
}

impl SmbNamedPipeClientBuilder {
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn server(mut self, server: impl Into<String>) -> Self {
        self.server = Some(server.into());
        self
    }

    pub fn domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    pub fn username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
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

    pub fn connect_with_auth_provider<T, A>(
        self,
        mut transport: Smb2Transport<T>,
        auth: &mut A,
    ) -> Result<SmbNamedPipe<T>>
    where
        T: Read + Write,
        A: SmbAuthProvider,
    {
        let server = self.required_server()?;
        let pipe = self.required_pipe()?;
        if self.dialects.is_empty() {
            return Err(Error::InvalidPacket(
                "SMB named-pipe builder requires at least one dialect",
            ));
        }

        transport.negotiate(&self.dialects)?;
        transport.session_setup(&server, auth)?;
        match auth.session_key()? {
            Some(session_key) => transport.set_signing_key(session_key),
            None if self.signing_policy == SigningPolicy::Required => {
                return Err(Error::InvalidPacket(
                    "SMB signing is required but auth provider returned no session key",
                ));
            }
            None => {}
        }
        transport.open_named_pipe(&server, &pipe)
    }

    #[cfg(feature = "ntlm-sspi")]
    pub fn connect_ntlm(self) -> Result<SmbNamedPipe<TcpStream>> {
        let host = self.required_host()?;
        let domain = self.required_domain()?;
        let username = self.required_username()?;
        let password = self.required_password()?;
        let stream = TcpStream::connect((host.as_str(), 445))
            .map_err(|err| Error::Io(format!("connect to SMB port 445 failed: {err}")))?;
        let transport = Smb2Transport::new(stream);
        let mut auth = NtlmAuthProvider::new(&domain, &username, &password)?;
        self.connect_with_auth_provider(transport, &mut auth)
    }

    #[cfg(feature = "kerberos-gssapi")]
    pub fn connect_kerberos(self) -> Result<SmbNamedPipe<TcpStream>> {
        let host = self.required_host()?;
        let stream = TcpStream::connect((host.as_str(), 445))
            .map_err(|err| Error::Io(format!("connect to SMB port 445 failed: {err}")))?;
        let transport = Smb2Transport::new(stream);
        let mut auth = GssapiKerberosAuthProvider::new()?;
        self.connect_with_auth_provider(transport, &mut auth)
    }

    fn required_server(&self) -> Result<String> {
        required_field(&self.server, "SMB named-pipe builder requires a server")
    }

    #[cfg(any(feature = "ntlm-sspi", feature = "kerberos-gssapi"))]
    fn required_host(&self) -> Result<String> {
        required_field(&self.host, "SMB named-pipe builder requires a host")
    }

    #[cfg(feature = "ntlm-sspi")]
    fn required_domain(&self) -> Result<String> {
        required_field(&self.domain, "SMB named-pipe builder requires a domain")
    }

    #[cfg(feature = "ntlm-sspi")]
    fn required_username(&self) -> Result<String> {
        required_field(&self.username, "SMB named-pipe builder requires a username")
    }

    #[cfg(feature = "ntlm-sspi")]
    fn required_password(&self) -> Result<String> {
        required_field(&self.password, "SMB named-pipe builder requires a password")
    }

    fn required_pipe(&self) -> Result<String> {
        required_field(&self.pipe, "SMB named-pipe builder requires a pipe")
    }
}

fn required_field(value: &Option<String>, message: &'static str) -> Result<String> {
    value
        .as_ref()
        .filter(|value| !value.is_empty())
        .cloned()
        .ok_or(Error::InvalidPacket(message))
}
