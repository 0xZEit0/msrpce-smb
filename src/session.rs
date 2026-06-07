use std::collections::VecDeque;

#[cfg(feature = "kerberos-gssapi")]
use libgssapi_sys as gss;
#[cfg(feature = "ntlm-sspi")]
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, DataRepresentation, Ntlm,
    SecurityBuffer, SecurityStatus, Sspi, SspiImpl, Username,
};

use crate::{Error, Result, Smb2Header};

pub trait SmbAuthProvider {
    fn init_context(&mut self, target: &str) -> Result<Vec<u8>>;
    fn step(&mut self, challenge: &[u8]) -> Result<Vec<u8>>;
    fn session_key(&self) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

pub struct RawTokenAuthProvider {
    initial_token: Vec<u8>,
    response_tokens: VecDeque<Vec<u8>>,
    session_key: Option<Vec<u8>>,
}

impl RawTokenAuthProvider {
    pub fn new(initial_token: Vec<u8>, response_tokens: Vec<Vec<u8>>) -> Self {
        Self {
            initial_token,
            response_tokens: response_tokens.into(),
            session_key: None,
        }
    }

    pub fn with_session_key(mut self, session_key: Vec<u8>) -> Self {
        self.session_key = Some(session_key);
        self
    }
}

impl SmbAuthProvider for RawTokenAuthProvider {
    fn init_context(&mut self, _target: &str) -> Result<Vec<u8>> {
        Ok(self.initial_token.clone())
    }

    fn step(&mut self, _challenge: &[u8]) -> Result<Vec<u8>> {
        self.response_tokens.pop_front().ok_or(Error::InvalidPacket(
            "external auth token provider is exhausted",
        ))
    }

    fn session_key(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.session_key.clone())
    }
}

#[cfg(feature = "kerberos-gssapi")]
pub struct GssapiKerberosAuthProvider {
    service_principal: Option<String>,
    context: Option<GssapiClientContext>,
}

#[cfg(feature = "kerberos-gssapi")]
impl GssapiKerberosAuthProvider {
    pub fn new() -> Result<Self> {
        Ok(Self {
            service_principal: None,
            context: None,
        })
    }

    pub fn with_service_principal(mut self, service: impl Into<String>) -> Self {
        self.service_principal = Some(service.into());
        self
    }

    pub fn service_principal(&self) -> Option<&str> {
        self.service_principal.as_deref()
    }

    pub fn service_name_for_target(target: &str) -> String {
        if target.contains('@') {
            return target.to_string();
        }
        target
            .split_once('/')
            .map(|(service, host)| format!("{service}@{host}"))
            .unwrap_or_else(|| target.to_string())
    }

    fn build_context(&self, target: &str, dce_style: bool) -> Result<GssapiClientContext> {
        let service_name = self
            .service_principal
            .clone()
            .unwrap_or_else(|| Self::service_name_for_target(target));
        GssapiClientContext::new(&service_name, dce_style)
    }
}

#[cfg(feature = "kerberos-gssapi")]
impl SmbAuthProvider for GssapiKerberosAuthProvider {
    fn init_context(&mut self, target: &str) -> Result<Vec<u8>> {
        let mut context = self.build_context(target, false)?;
        let token = context
            .step(None)
            .map_err(|err| Error::Io(format!("GSSAPI initial token failed: {err}")))?
            .map(|token| token.to_vec())
            .ok_or(Error::InvalidPacket("GSSAPI initial token is empty"))?;
        self.context = Some(context);
        Ok(token)
    }

    fn step(&mut self, challenge: &[u8]) -> Result<Vec<u8>> {
        let context = self
            .context
            .as_mut()
            .ok_or(Error::InvalidPacket("GSSAPI context is not initialized"))?;
        context
            .step(Some(challenge))
            .map_err(|err| Error::Io(format!("GSSAPI token step failed: {err}")))?
            .map(|token| token.to_vec())
            .map_or_else(|| Ok(Vec::new()), Ok)
    }

    fn session_key(&self) -> Result<Option<Vec<u8>>> {
        self.context
            .as_ref()
            .map(GssapiClientContext::session_key)
            .unwrap_or(Ok(None))
    }
}

#[cfg(feature = "kerberos-gssapi")]
struct GssapiClientContext {
    credential: gss::gss_cred_id_t,
    name: gss::gss_name_t,
    context: gss::gss_ctx_id_t,
    dce_style: bool,
}

#[cfg(feature = "kerberos-gssapi")]
impl GssapiClientContext {
    fn new(service_name: &str, dce_style: bool) -> Result<Self> {
        let name = import_gssapi_service_name(service_name)?;
        match acquire_gssapi_credentials() {
            Ok(credential) => Ok(Self {
                credential,
                name,
                context: std::ptr::null_mut(),
                dce_style,
            }),
            Err(err) => {
                release_gssapi_name(name);
                Err(err)
            }
        }
    }

    fn step(&mut self, input: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
        let mut minor = 0;
        let mut actual_mech = std::ptr::null_mut();
        let mut output_token = empty_gssapi_buffer();
        let mut actual_flags = 0;
        let mut lifetime = 0;
        let mut mech_oid = kerberos_mech_oid();
        let mut input_token = input
            .map(input_gssapi_buffer)
            .unwrap_or_else(empty_gssapi_buffer);
        let input_token_ptr = if input.is_some() {
            &mut input_token as *mut gss::gss_buffer_desc
        } else {
            std::ptr::null_mut()
        };

        let major = unsafe {
            gss::gss_init_sec_context(
                &mut minor,
                self.credential,
                &mut self.context,
                self.name,
                &mut mech_oid,
                self.request_flags(),
                0,
                std::ptr::null_mut(),
                input_token_ptr,
                &mut actual_mech,
                &mut output_token,
                &mut actual_flags,
                &mut lifetime,
            )
        };

        if major != gss::GSS_S_COMPLETE && major != gss::GSS_S_CONTINUE_NEEDED {
            release_gssapi_buffer(&mut output_token);
            return Err(Error::Io(format!(
                "GSSAPI init security context failed: major=0x{major:08X} minor=0x{minor:08X}"
            )));
        }

        let token = copy_gssapi_buffer(&output_token);
        release_gssapi_buffer(&mut output_token);
        Ok((!token.is_empty()).then_some(token))
    }

    fn request_flags(&self) -> u32 {
        let mut flags = gss::GSS_C_MUTUAL_FLAG | gss::GSS_C_INTEG_FLAG;
        if self.dce_style {
            flags |= gss::GSS_C_DCE_STYLE;
        }
        flags
    }

    fn session_key(&self) -> Result<Option<Vec<u8>>> {
        if self.context.is_null() {
            return Ok(None);
        }

        let mut minor = 0;
        let mut buffer_set = std::ptr::null_mut();
        let mut session_key_oid = odbc_session_key_oid();
        let mut major = unsafe {
            gss::gss_inquire_sec_context_by_oid(
                &mut minor,
                self.context,
                &mut session_key_oid,
                &mut buffer_set,
            )
        };
        if major != gss::GSS_S_COMPLETE {
            let mut sspi_session_key_oid = sspi_session_key_oid();
            major = unsafe {
                gss::gss_inquire_sec_context_by_oid(
                    &mut minor,
                    self.context,
                    &mut sspi_session_key_oid,
                    &mut buffer_set,
                )
            };
            if major != gss::GSS_S_COMPLETE {
                return Err(Error::Io(format!(
                    "GSSAPI session key unavailable: major=0x{major:08X} minor=0x{minor:08X}"
                )));
            }
        }

        let key = copy_first_gssapi_buffer_set_member(buffer_set);
        unsafe {
            gss::gss_release_buffer_set(&mut minor, &mut buffer_set);
        }
        Ok(key.map(normalize_smb_session_key))
    }
}

#[cfg(feature = "kerberos-gssapi")]
fn normalize_smb_session_key(mut key: Vec<u8>) -> Vec<u8> {
    key.resize(16, 0);
    key.truncate(16);
    key
}

#[cfg(feature = "kerberos-gssapi")]
impl Drop for GssapiClientContext {
    fn drop(&mut self) {
        let mut minor = 0;
        if !self.context.is_null() {
            unsafe {
                gss::gss_delete_sec_context(&mut minor, &mut self.context, std::ptr::null_mut());
            }
        }
        if !self.credential.is_null() {
            unsafe {
                gss::gss_release_cred(&mut minor, &mut self.credential);
            }
        }
        release_gssapi_name(self.name);
    }
}

#[cfg(feature = "kerberos-gssapi")]
fn import_gssapi_service_name(service_name: &str) -> Result<gss::gss_name_t> {
    let mut minor = 0;
    let mut name = std::ptr::null_mut();
    let mut buffer = input_gssapi_buffer(service_name.as_bytes());
    let major = unsafe {
        gss::gss_import_name(
            &mut minor,
            &mut buffer,
            gss::GSS_C_NT_HOSTBASED_SERVICE,
            &mut name,
        )
    };
    if major == gss::GSS_S_COMPLETE {
        Ok(name)
    } else {
        Err(Error::Io(format!(
            "GSSAPI import service name failed: major=0x{major:08X} minor=0x{minor:08X}"
        )))
    }
}

#[cfg(feature = "kerberos-gssapi")]
fn acquire_gssapi_credentials() -> Result<gss::gss_cred_id_t> {
    let mut minor = 0;
    let mut credential = std::ptr::null_mut();
    let major = unsafe {
        gss::gss_acquire_cred(
            &mut minor,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            gss::GSS_C_INITIATE as i32,
            &mut credential,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if major == gss::GSS_S_COMPLETE {
        Ok(credential)
    } else {
        Err(Error::Io(format!(
            "GSSAPI acquire default credentials failed: major=0x{major:08X} minor=0x{minor:08X}"
        )))
    }
}

#[cfg(feature = "kerberos-gssapi")]
fn release_gssapi_name(mut name: gss::gss_name_t) {
    if !name.is_null() {
        let mut minor = 0;
        unsafe {
            gss::gss_release_name(&mut minor, &mut name);
        }
    }
}

#[cfg(feature = "kerberos-gssapi")]
fn empty_gssapi_buffer() -> gss::gss_buffer_desc {
    gss::gss_buffer_desc {
        length: 0,
        value: std::ptr::null_mut(),
    }
}

#[cfg(feature = "kerberos-gssapi")]
fn input_gssapi_buffer(bytes: &[u8]) -> gss::gss_buffer_desc {
    gss::gss_buffer_desc {
        length: bytes.len(),
        value: bytes.as_ptr() as *mut std::ffi::c_void,
    }
}

#[cfg(feature = "kerberos-gssapi")]
fn oid_from_static_bytes(bytes: &'static [u8]) -> gss::gss_OID_desc {
    gss::gss_OID_desc {
        length: bytes.len() as gss::OM_uint32,
        elements: bytes.as_ptr() as *mut std::ffi::c_void,
    }
}

#[cfg(feature = "kerberos-gssapi")]
fn kerberos_mech_oid() -> gss::gss_OID_desc {
    oid_from_static_bytes(b"\x2a\x86\x48\x86\xf7\x12\x01\x02\x02")
}

#[cfg(feature = "kerberos-gssapi")]
fn sspi_session_key_oid() -> gss::gss_OID_desc {
    oid_from_static_bytes(b"\x2a\x86\x48\x86\xf7\x12\x01\x02\x02\x05\x05")
}

#[cfg(feature = "kerberos-gssapi")]
fn odbc_session_key_oid() -> gss::gss_OID_desc {
    oid_from_static_bytes(b"\x2a\x86\x48\x86\xf7\x12\x01\x02\x02\x05\x19")
}

#[cfg(feature = "kerberos-gssapi")]
fn copy_gssapi_buffer(buffer: &gss::gss_buffer_desc) -> Vec<u8> {
    if buffer.value.is_null() || buffer.length == 0 {
        return Vec::new();
    }
    unsafe { std::slice::from_raw_parts(buffer.value.cast::<u8>(), buffer.length).to_vec() }
}

#[cfg(feature = "kerberos-gssapi")]
fn release_gssapi_buffer(buffer: &mut gss::gss_buffer_desc) {
    if !buffer.value.is_null() {
        let mut minor = 0;
        unsafe {
            gss::gss_release_buffer(&mut minor, buffer);
        }
    }
}

#[cfg(feature = "kerberos-gssapi")]
fn copy_first_gssapi_buffer_set_member(buffer_set: gss::gss_buffer_set_t) -> Option<Vec<u8>> {
    if buffer_set.is_null() {
        return None;
    }
    unsafe {
        let set = &*buffer_set;
        if set.count == 0 || set.elements.is_null() {
            return None;
        }
        let first = &*set.elements;
        Some(copy_gssapi_buffer(first))
    }
}

#[cfg(feature = "ntlm-sspi")]
pub struct NtlmAuthProvider {
    ntlm: Ntlm,
    identity: AuthIdentity,
    credentials_handle: Option<<Ntlm as SspiImpl>::CredentialsHandle>,
    target: Option<String>,
}

#[cfg(feature = "ntlm-sspi")]
impl NtlmAuthProvider {
    pub fn new(domain: &str, username: &str, password: &str) -> Result<Self> {
        let username = Username::new(username, Some(domain))
            .map_err(|err| Error::Io(format!("NTLM username setup failed: {err}")))?;
        Ok(Self {
            ntlm: Ntlm::new(),
            identity: AuthIdentity {
                username,
                password: password.to_string().into(),
            },
            credentials_handle: None,
            target: None,
        })
    }

    fn next_token(&mut self, input: Option<&[u8]>, flags: ClientRequestFlags) -> Result<Vec<u8>> {
        let credentials_handle = self
            .credentials_handle
            .as_mut()
            .ok_or(Error::InvalidPacket("NTLM credentials are not initialized"))?;
        let target = self
            .target
            .as_deref()
            .ok_or(Error::InvalidPacket("NTLM target is not initialized"))?;
        let mut output_buffer = vec![SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut input_buffer =
            input.map(|token| vec![SecurityBuffer::new(token.to_vec(), BufferType::Token)]);

        let mut builder = self
            .ntlm
            .initialize_security_context()
            .with_credentials_handle(credentials_handle)
            .with_context_requirements(flags)
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(target)
            .with_output(&mut output_buffer);

        if let Some(input_buffer) = input_buffer.as_mut() {
            builder = builder.with_input(input_buffer);
        }

        let result = self
            .ntlm
            .initialize_security_context_impl(&mut builder)
            .map_err(|err| Error::Io(format!("NTLM initialize failed: {err}")))?
            .resolve_to_result()
            .map_err(|err| Error::Io(format!("NTLM token generation failed: {err}")))?;

        if matches!(
            result.status,
            SecurityStatus::CompleteAndContinue | SecurityStatus::CompleteNeeded
        ) {
            self.ntlm
                .complete_auth_token(&mut output_buffer)
                .map_err(|err| Error::Io(format!("NTLM complete token failed: {err}")))?;
        }

        Ok(output_buffer.remove(0).buffer)
    }

    pub fn established_session_key(&self) -> Result<Vec<u8>> {
        self.ntlm
            .query_context_session_key()
            .map(|keys| keys.session_key.as_ref().clone())
            .map_err(|err| Error::Io(format!("NTLM session key unavailable: {err}")))
    }
}

#[cfg(feature = "ntlm-sspi")]
impl SmbAuthProvider for NtlmAuthProvider {
    fn init_context(&mut self, target: &str) -> Result<Vec<u8>> {
        let credentials = self
            .ntlm
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&self.identity)
            .execute(&mut self.ntlm)
            .map_err(|err| Error::Io(format!("NTLM acquire credentials failed: {err}")))?;
        self.credentials_handle = Some(credentials.credentials_handle);
        self.target = Some(target.to_string());
        self.next_token(None, ClientRequestFlags::CONFIDENTIALITY)
    }

    fn step(&mut self, challenge: &[u8]) -> Result<Vec<u8>> {
        self.next_token(Some(challenge), ClientRequestFlags::CONFIDENTIALITY)
    }

    fn session_key(&self) -> Result<Option<Vec<u8>>> {
        match self.ntlm.query_context_session_key() {
            Ok(keys) => Ok(Some(keys.session_key.as_ref().clone())),
            Err(_) => Ok(None),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSetupRequest {
    pub security_mode: u8,
    pub capabilities: u32,
    pub previous_session_id: u64,
    pub security_buffer: Vec<u8>,
}

impl SessionSetupRequest {
    pub fn new(security_buffer: Vec<u8>) -> Self {
        Self {
            security_mode: 1,
            capabilities: 0,
            previous_session_id: 0,
            security_buffer,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(24 + self.security_buffer.len());
        bytes.extend_from_slice(&25u16.to_le_bytes());
        bytes.push(0);
        bytes.push(self.security_mode);
        bytes.extend_from_slice(&self.capabilities.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&88u16.to_le_bytes());
        bytes.extend_from_slice(&(self.security_buffer.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&self.previous_session_id.to_le_bytes());
        bytes.extend_from_slice(&self.security_buffer);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 24 {
            return Err(Error::InvalidPacket(
                "SMB2 session setup request requires at least 24 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 25 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 session setup request structure size",
            ));
        }
        let buffer_offset = u16::from_le_bytes([bytes[12], bytes[13]]) as usize;
        let buffer_length = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
        let local_start =
            buffer_offset
                .checked_sub(Smb2Header::LEN)
                .ok_or(Error::InvalidPacket(
                    "session setup token offset before body",
                ))?;
        let local_end = local_start
            .checked_add(buffer_length)
            .ok_or(Error::InvalidPacket("session setup token overflow"))?;
        if local_end > bytes.len() {
            return Err(Error::InvalidPacket("session setup token is truncated"));
        }

        Ok(Self {
            security_mode: bytes[3],
            capabilities: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            previous_session_id: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            security_buffer: bytes[local_start..local_end].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSetupResponse {
    pub session_flags: u16,
    pub security_buffer: Vec<u8>,
}

impl SessionSetupResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(8 + self.security_buffer.len());
        bytes.extend_from_slice(&9u16.to_le_bytes());
        bytes.extend_from_slice(&self.session_flags.to_le_bytes());
        bytes.extend_from_slice(&72u16.to_le_bytes());
        bytes.extend_from_slice(&(self.security_buffer.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&self.security_buffer);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 {
            return Err(Error::InvalidPacket(
                "SMB2 session setup response requires at least 8 bytes",
            ));
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != 9 {
            return Err(Error::InvalidPacket(
                "invalid SMB2 session setup response structure size",
            ));
        }
        let buffer_offset = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
        let buffer_length = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
        let local_start =
            buffer_offset
                .checked_sub(Smb2Header::LEN)
                .ok_or(Error::InvalidPacket(
                    "session setup response token offset before body",
                ))?;
        let local_end = local_start
            .checked_add(buffer_length)
            .ok_or(Error::InvalidPacket(
                "session setup response token overflow",
            ))?;
        if local_end > bytes.len() {
            return Err(Error::InvalidPacket(
                "session setup response token is truncated",
            ));
        }

        Ok(Self {
            session_flags: u16::from_le_bytes([bytes[2], bytes[3]]),
            security_buffer: bytes[local_start..local_end].to_vec(),
        })
    }
}
