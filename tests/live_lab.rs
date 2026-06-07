use std::collections::HashMap;
use std::fs;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;

#[cfg(feature = "kerberos-gssapi")]
use msrpce_dcerpc::AuthLevel;
#[cfg(feature = "kerberos-gssapi")]
use msrpce_dcerpc::GssapiKerberosRpcAuthProvider;
#[cfg(feature = "ntlm-sspi")]
use msrpce_dcerpc::{AuthLevel as RpcAuthLevel, NtlmRpcAuthProvider};
#[cfg(feature = "ntlm-sspi")]
use msrpce_dcerpc::{
    Error as RpcError, InterfaceId, NcacnNpTransport, PresentationContext,
    PresentationRejectReason, PresentationResultCode, RpcClient,
    BIND_TIME_FEATURE_KEEP_CONNECTION_ON_ORPHAN, BIND_TIME_FEATURE_SECURITY_CONTEXT_MULTIPLEXING,
};
#[cfg(all(feature = "kerberos-gssapi", not(feature = "ntlm-sspi")))]
use msrpce_dcerpc::{InterfaceId, NcacnNpTransport, PresentationContext, RpcClient};
#[cfg(feature = "ntlm-sspi")]
use msrpce_ndr::NdrDeserialize;
use msrpce_ndr::{Ndr, NdrCursor, NdrResult, NdrSerialize};
#[cfg(feature = "ntlm-sspi")]
use msrpce_smb::{Command, Error as SmbError, NtStatus, NtlmAuthProvider, SmbNamedPipeClient};
use msrpce_smb::{Dialect, Smb2Transport};
#[cfg(feature = "kerberos-gssapi")]
use msrpce_smb::{GssapiKerberosAuthProvider, SmbAuthProvider};
#[cfg(any(feature = "ntlm-sspi", feature = "kerberos-gssapi"))]
use msrpce_smb::{NcacnNpClient, RpcAuth};
#[cfg(any(feature = "ntlm-sspi", feature = "kerberos-gssapi"))]
use uuid::Uuid;

struct NetrWkstaGetInfoRequest {
    server_name_referent_id: u32,
    level: u32,
}

impl NdrSerialize for NetrWkstaGetInfoRequest {
    fn serialize(&self, cursor: &mut NdrCursor) -> NdrResult<()> {
        self.server_name_referent_id.serialize(cursor)?;
        self.level.serialize(cursor)
    }
}

#[derive(Debug, PartialEq, Eq)]
#[cfg(feature = "ntlm-sspi")]
struct NetrWkstaGetInfoResponse {
    return_code: u32,
}

#[cfg(feature = "ntlm-sspi")]
impl NdrDeserialize for NetrWkstaGetInfoResponse {
    fn deserialize(cursor: &mut NdrCursor) -> NdrResult<Self> {
        let remaining = cursor.remaining();
        if remaining > 4 {
            cursor.read_bytes(remaining - 4)?;
        }
        Ok(Self {
            return_code: u32::deserialize(cursor)?,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
#[cfg(feature = "ntlm-sspi")]
struct ReturnCodeResponse {
    return_code: u32,
}

#[cfg(feature = "ntlm-sspi")]
impl NdrDeserialize for ReturnCodeResponse {
    fn deserialize(cursor: &mut NdrCursor) -> NdrResult<Self> {
        let remaining = cursor.remaining();
        if remaining > 4 {
            cursor.read_bytes(remaining - 4)?;
        }
        Ok(Self {
            return_code: u32::deserialize(cursor)?,
        })
    }
}

fn wkssvc_get_info_request() -> NetrWkstaGetInfoRequest {
    NetrWkstaGetInfoRequest {
        server_name_referent_id: 0,
        level: 100,
    }
}

fn srvsvc_get_info_stub(server_unc: &str, level: u32) -> Vec<u8> {
    let mut stub = Vec::new();
    stub.extend_from_slice(&0x0002_0000u32.to_le_bytes());
    let units = server_unc.encode_utf16().collect::<Vec<_>>();
    let count = (units.len() + 1) as u32;
    stub.extend_from_slice(&count.to_le_bytes());
    stub.extend_from_slice(&0u32.to_le_bytes());
    stub.extend_from_slice(&count.to_le_bytes());
    for unit in units {
        stub.extend_from_slice(&unit.to_le_bytes());
    }
    stub.extend_from_slice(&0u16.to_le_bytes());
    while !stub.len().is_multiple_of(4) {
        stub.push(0);
    }
    stub.extend_from_slice(&level.to_le_bytes());
    stub
}

fn live_lab_guard() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn lab_var(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| dotenv_values().remove(name))
}

fn dotenv_values() -> HashMap<String, String> {
    let mut values = HashMap::new();
    let Ok(content) = fs::read_to_string("../.env") else {
        return values;
    };

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        values.insert(
            key.trim().to_string(),
            value
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string(),
        );
    }

    values
}

fn tcp_connect(host: &str, port: u16) -> std::io::Result<TcpStream> {
    let address = (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::other("lab host did not resolve"))?;
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(stream)
}

#[cfg(feature = "ntlm-sspi")]
fn configured_credentials() -> Option<(String, String, String, String, String)> {
    Some((
        lab_var("MSRPCE_LAB_HOST")?,
        lab_var("MSRPCE_LAB_SERVER")?,
        lab_var("MSRPCE_LAB_DOMAIN")?,
        lab_var("MSRPCE_LAB_USERNAME")?,
        lab_var("MSRPCE_LAB_PASSWORD")?,
    ))
}

#[cfg(feature = "kerberos-gssapi")]
fn configured_kerberos() -> Option<(String, String)> {
    let host = lab_var("MSRPCE_LAB_HOST")?;
    let server = lab_var("MSRPCE_LAB_SERVER")?;
    configure_krb5ccname_from_env_or_dotenv();
    configure_krb5_config_from_env_or_dotenv();
    if std::env::var_os("KRB5CCNAME").is_none() {
        eprintln!("skipping live Kerberos test: KRB5CCNAME is not configured");
        return None;
    }
    if std::env::var_os("KRB5_CONFIG").is_none() {
        eprintln!("skipping live Kerberos test: KRB5_CONFIG is not configured");
        return None;
    }
    Some((host, server))
}

#[cfg(feature = "kerberos-gssapi")]
fn configure_krb5ccname_from_env_or_dotenv() {
    if std::env::var_os("KRB5CCNAME").is_some() {
        return;
    }

    let Some(cache) = dotenv_values().remove("KRB5CCNAME") else {
        return;
    };
    std::env::set_var("KRB5CCNAME", resolve_krb5ccname_from_dotenv(&cache));
}

#[cfg(feature = "kerberos-gssapi")]
fn configure_krb5_config_from_env_or_dotenv() {
    if std::env::var_os("KRB5_CONFIG").is_some() {
        return;
    };

    if let Some(config) = dotenv_values().remove("KRB5_CONFIG") {
        std::env::set_var("KRB5_CONFIG", resolve_dotenv_path(&config, ""));
        return;
    }

    let default_config = std::path::Path::new("../msrpce-krb5.conf");
    if default_config.exists() {
        std::env::set_var("KRB5_CONFIG", default_config);
    }
}

#[cfg(feature = "kerberos-gssapi")]
fn resolve_krb5ccname_from_dotenv(cache: &str) -> String {
    if let Some(path) = cache
        .strip_prefix("FILE:")
        .or_else(|| cache.strip_prefix("file:"))
    {
        return resolve_dotenv_path(path, "FILE:");
    }
    if cache.contains(':') {
        return cache.to_string();
    }
    resolve_dotenv_path(cache, "")
}

#[cfg(feature = "kerberos-gssapi")]
fn resolve_dotenv_path(path: &str, prefix: &str) -> String {
    let path = std::path::Path::new(path);
    if path.is_absolute() {
        return format!("{prefix}{}", path.display());
    }
    let base = std::path::PathBuf::from("../.env")
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    format!("{prefix}{}", base.join(path).display())
}

#[test]
fn wkssvc_get_info_request_matches_golden_stub() {
    let stub = Ndr::new().serialize(&wkssvc_get_info_request()).unwrap();

    assert_eq!(stub, [0, 0, 0, 0, 100, 0, 0, 0]);
}

#[test]
fn srvsvc_get_info_request_matches_rpcclient_capture_shape() {
    let stub = srvsvc_get_info_stub(r"\\192.168.122.10", 101);

    assert_eq!(stub.len(), 56);
    assert_eq!(&stub[0..4], &0x0002_0000u32.to_le_bytes());
    assert_eq!(&stub[4..8], &17u32.to_le_bytes());
    assert_eq!(&stub[8..12], &0u32.to_le_bytes());
    assert_eq!(&stub[12..16], &17u32.to_le_bytes());
    assert_eq!(&stub[52..56], &101u32.to_le_bytes());
}

#[cfg(feature = "ntlm-sspi")]
fn authenticated_transport() -> Smb2Transport<TcpStream> {
    let (host, server, domain, username, password) =
        configured_credentials().expect("live lab credentials are configured");
    let stream = tcp_connect(&host, 445).expect("connect to lab SMB port 445");
    let mut transport = Smb2Transport::new(stream);
    transport
        .negotiate(&[
            Dialect::Smb202,
            Dialect::Smb210,
            Dialect::Smb300,
            Dialect::Smb302,
        ])
        .expect("SMB2 negotiate with lab server");

    let mut auth = NtlmAuthProvider::new(&domain, &username, &password).expect("create NTLM auth");
    transport
        .session_setup(&server, &mut auth)
        .expect("SMB2 NTLM session setup with lab server");
    transport.set_signing_key(auth.established_session_key().expect("NTLM session key"));
    transport
}

#[cfg(feature = "ntlm-sspi")]
struct NativeRpcInterface {
    name: &'static str,
    pipe: &'static str,
    interface: InterfaceId,
}

#[cfg(feature = "ntlm-sspi")]
fn native_rpc_interfaces() -> Vec<NativeRpcInterface> {
    vec![
        NativeRpcInterface {
            name: "LSARPC",
            pipe: "lsarpc",
            interface: InterfaceId::new(
                Uuid::from_u128(0x12345778_1234_abcd_ef00_0123456789ab),
                0,
                0,
            ),
        },
        NativeRpcInterface {
            name: "SAMR",
            pipe: "samr",
            interface: InterfaceId::new(
                Uuid::from_u128(0x12345778_1234_abcd_ef00_0123456789ac),
                1,
                0,
            ),
        },
        NativeRpcInterface {
            name: "SVCCTL",
            pipe: "svcctl",
            interface: InterfaceId::new(
                Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003),
                2,
                0,
            ),
        },
        NativeRpcInterface {
            name: "SRVSVC",
            pipe: "srvsvc",
            interface: InterfaceId::new(
                Uuid::from_u128(0x4b324fc8_1670_01d3_1278_5a47bf6ee188),
                3,
                0,
            ),
        },
        NativeRpcInterface {
            name: "WKSSVC",
            pipe: "wkssvc",
            interface: InterfaceId::new(
                Uuid::from_u128(0x6bffd098_a112_3610_9833_46c3f87e345a),
                1,
                0,
            ),
        },
    ]
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_rpc_bind_native_ad_windows_interfaces_against_configured_lab() {
    let Some((_, server, _, _, _)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();

    for endpoint in native_rpc_interfaces() {
        let transport = authenticated_transport();
        let pipe = transport
            .open_named_pipe(&server, endpoint.pipe)
            .unwrap_or_else(|err| panic!("open {} named pipe: {err}", endpoint.pipe));
        let rpc_transport = NcacnNpTransport::new(pipe);

        let client = RpcClient::bind(rpc_transport, endpoint.interface)
            .unwrap_or_else(|err| panic!("bind {} over ncacn_np: {err}", endpoint.name));

        assert_ne!(
            client.transport().pipe().tree_id(),
            0,
            "{} tree id is non-zero",
            endpoint.name
        );
    }
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_rpc_invalid_opnum_returns_fault_on_native_interfaces() {
    let Some((_, server, _, _, _)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();

    for endpoint in native_rpc_interfaces() {
        let transport = authenticated_transport();
        let pipe = transport
            .open_named_pipe(&server, endpoint.pipe)
            .unwrap_or_else(|err| panic!("open {} named pipe: {err}", endpoint.pipe));
        let rpc_transport = NcacnNpTransport::new(pipe);
        let mut client = RpcClient::bind(rpc_transport, endpoint.interface)
            .unwrap_or_else(|err| panic!("bind {} over ncacn_np: {err}", endpoint.name));

        let err = match client.call_raw(u16::MAX, &[]) {
            Ok(_) => panic!("{} invalid opnum must not succeed", endpoint.name),
            Err(err) => err,
        };

        assert!(
            matches!(err, RpcError::Fault { status } if status != 0),
            "{} invalid opnum returned unexpected error: {err}",
            endpoint.name
        );
    }
}

#[test]
fn live_smb2_negotiate_against_configured_lab() {
    let Some(host) = lab_var("MSRPCE_LAB_HOST") else {
        eprintln!("skipping live lab test: MSRPCE_LAB_HOST is not configured");
        return;
    };
    let _guard = live_lab_guard();

    let stream = tcp_connect(&host, 445).expect("connect to lab SMB port 445");
    let mut transport = Smb2Transport::new(stream);

    let response = transport
        .negotiate(&[
            Dialect::Smb202,
            Dialect::Smb210,
            Dialect::Smb300,
            Dialect::Smb302,
        ])
        .expect("SMB2 negotiate with lab server");

    assert!(
        matches!(
            response.dialect,
            Dialect::Smb202 | Dialect::Smb210 | Dialect::Smb300 | Dialect::Smb302
        ),
        "unexpected negotiated dialect: {:?}",
        response.dialect
    );
    assert!(response.max_read_size > 0);
    assert!(response.max_write_size > 0);
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_smb2_ntlm_session_setup_against_configured_lab() {
    let Some(host) = lab_var("MSRPCE_LAB_HOST") else {
        eprintln!("skipping live lab test: MSRPCE_LAB_HOST is not configured");
        return;
    };
    let Some(server) = lab_var("MSRPCE_LAB_SERVER") else {
        eprintln!("skipping live lab test: MSRPCE_LAB_SERVER is not configured");
        return;
    };
    let Some(domain) = lab_var("MSRPCE_LAB_DOMAIN") else {
        eprintln!("skipping live lab test: MSRPCE_LAB_DOMAIN is not configured");
        return;
    };
    let Some(username) = lab_var("MSRPCE_LAB_USERNAME") else {
        eprintln!("skipping live lab test: MSRPCE_LAB_USERNAME is not configured");
        return;
    };
    let Some(password) = lab_var("MSRPCE_LAB_PASSWORD") else {
        eprintln!("skipping live lab test: MSRPCE_LAB_PASSWORD is not configured");
        return;
    };
    let _guard = live_lab_guard();

    let stream = tcp_connect(&host, 445).expect("connect to lab SMB port 445");
    let mut transport = Smb2Transport::new(stream);
    transport
        .negotiate(&[
            Dialect::Smb202,
            Dialect::Smb210,
            Dialect::Smb300,
            Dialect::Smb302,
        ])
        .expect("SMB2 negotiate with lab server");

    let mut auth = NtlmAuthProvider::new(&domain, &username, &password).expect("create NTLM auth");
    let session_id = transport
        .session_setup(&server, &mut auth)
        .expect("SMB2 NTLM session setup with lab server");

    assert_ne!(session_id, 0);
}

#[test]
#[cfg(feature = "kerberos-gssapi")]
fn live_smb2_kerberos_session_setup_against_configured_lab() {
    let Some((host, server)) = configured_kerberos() else {
        return;
    };
    let _guard = live_lab_guard();

    let stream = tcp_connect(&host, 445).expect("connect to lab SMB port 445");
    let mut transport = Smb2Transport::new(stream);
    transport
        .negotiate(&[
            Dialect::Smb202,
            Dialect::Smb210,
            Dialect::Smb300,
            Dialect::Smb302,
        ])
        .expect("SMB2 negotiate with lab server");

    let mut auth = GssapiKerberosAuthProvider::new().expect("create Kerberos auth provider");
    let session_id = transport
        .session_setup(&server, &mut auth)
        .expect("SMB2 Kerberos session setup with lab server");
    let session_key = auth
        .session_key()
        .expect("query Kerberos session key")
        .expect("Kerberos session key is available");

    assert_ne!(session_id, 0);
    assert!(!session_key.is_empty());
}

#[test]
#[cfg(feature = "kerberos-gssapi")]
fn live_rpc_bind_svcctl_over_kerberos_smb_named_pipe_against_configured_lab() {
    let Some((host, server)) = configured_kerberos() else {
        return;
    };
    let _guard = live_lab_guard();

    let stream = tcp_connect(&host, 445).expect("connect to lab SMB port 445");
    let mut transport = Smb2Transport::new(stream);
    transport
        .negotiate(&[
            Dialect::Smb202,
            Dialect::Smb210,
            Dialect::Smb300,
            Dialect::Smb302,
        ])
        .expect("SMB2 negotiate with lab server");
    let mut auth = GssapiKerberosAuthProvider::new().expect("create Kerberos auth provider");
    transport
        .session_setup(&server, &mut auth)
        .expect("SMB2 Kerberos session setup with lab server");
    let session_key = auth
        .session_key()
        .expect("query Kerberos session key")
        .expect("Kerberos session key is available");
    transport.set_signing_key(session_key);
    let pipe = transport
        .open_named_pipe(&server, "svcctl")
        .expect("open svcctl named pipe over Kerberos");
    let rpc_transport = NcacnNpTransport::new(pipe);
    let svcctl = InterfaceId::new(
        Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003),
        2,
        0,
    );

    let client =
        RpcClient::bind(rpc_transport, svcctl).expect("bind SVCCTL over Kerberos ncacn_np");

    assert_ne!(client.transport().pipe().tree_id(), 0);
}

#[test]
#[cfg(feature = "kerberos-gssapi")]
fn live_rpc_bind_svcctl_with_rpc_kerberos_connect_auth_against_configured_lab() {
    let Some((host, server)) = configured_kerberos() else {
        return;
    };
    let _guard = live_lab_guard();

    let stream = tcp_connect(&host, 445).expect("connect to lab SMB port 445");
    let mut transport = Smb2Transport::new(stream);
    transport
        .negotiate(&[
            Dialect::Smb202,
            Dialect::Smb210,
            Dialect::Smb300,
            Dialect::Smb302,
        ])
        .expect("SMB2 negotiate with lab server");
    let mut smb_auth = GssapiKerberosAuthProvider::new().expect("create SMB Kerberos provider");
    transport
        .session_setup(&server, &mut smb_auth)
        .expect("SMB2 Kerberos session setup with lab server");
    let session_key = smb_auth
        .session_key()
        .expect("query Kerberos session key")
        .expect("Kerberos session key is available");
    transport.set_signing_key(session_key);
    let pipe = transport
        .open_named_pipe(&server, "svcctl")
        .expect("open svcctl named pipe over Kerberos");
    let rpc_transport = NcacnNpTransport::new(pipe);
    let svcctl = InterfaceId::new(
        Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003),
        2,
        0,
    );
    let rpc_target =
        lab_var("MSRPCE_LAB_RPC_AUTH_TARGET").unwrap_or_else(|| format!("host/{server}"));
    let rpc_auth = GssapiKerberosRpcAuthProvider::new()
        .expect("create RPC Kerberos provider")
        .with_auth_level(AuthLevel::Connect);

    let client = RpcClient::bind_with_auth_provider(
        rpc_transport,
        vec![PresentationContext::new(
            0,
            svcctl.syntax_id(),
            vec![msrpce_dcerpc::TransferSyntax::Ndr32],
        )],
        &rpc_target,
        rpc_auth,
    )
    .expect("bind SVCCTL with DCE/RPC Kerberos connect auth");

    assert_ne!(client.transport().pipe().tree_id(), 0);
}

#[test]
#[cfg(feature = "kerberos-gssapi")]
fn live_high_level_rpc_bind_svcctl_with_kerberos_connect_auth_against_configured_lab() {
    let Some((host, server)) = configured_kerberos() else {
        return;
    };
    let _guard = live_lab_guard();
    let svcctl = InterfaceId::new(
        Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003),
        2,
        0,
    );
    let rpc_target =
        lab_var("MSRPCE_LAB_RPC_AUTH_TARGET").unwrap_or_else(|| format!("host/{server}"));

    let client = NcacnNpClient::builder()
        .host(host)
        .server(server)
        .pipe("svcctl")
        .kerberos()
        .rpc_auth(RpcAuth::KerberosConnect)
        .rpc_auth_target(rpc_target)
        .bind(svcctl)
        .expect("high-level SVCCTL bind with DCE/RPC Kerberos connect auth");

    assert_ne!(client.rpc_client().transport().pipe().tree_id(), 0);
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_rpc_bind_svcctl_with_rpc_ntlm_connect_auth_against_configured_lab() {
    let Some((_, server, domain, username, password)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let transport = authenticated_transport();
    let pipe = transport
        .open_named_pipe(&server, "svcctl")
        .expect("open svcctl named pipe");
    let rpc_transport = NcacnNpTransport::new(pipe);
    let svcctl = InterfaceId::new(
        Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003),
        2,
        0,
    );
    let rpc_auth = NtlmRpcAuthProvider::new(&domain, &username, &password)
        .expect("create RPC NTLM provider")
        .with_auth_level(RpcAuthLevel::Connect);

    let client = RpcClient::bind_with_auth_provider(
        rpc_transport,
        vec![PresentationContext::new(
            0,
            svcctl.syntax_id(),
            vec![msrpce_dcerpc::TransferSyntax::Ndr32],
        )],
        "",
        rpc_auth,
    )
    .expect("bind SVCCTL with DCE/RPC NTLM connect auth");

    assert_ne!(client.transport().pipe().tree_id(), 0);
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_high_level_rpc_bind_svcctl_with_ntlm_connect_auth_against_configured_lab() {
    let Some((host, server, domain, username, password)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let svcctl = InterfaceId::new(
        Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003),
        2,
        0,
    );

    let client = NcacnNpClient::builder()
        .host(host)
        .server(server)
        .pipe("svcctl")
        .ntlm(domain, username, password)
        .rpc_auth(RpcAuth::NtlmConnect)
        .bind(svcctl)
        .expect("high-level SVCCTL bind with DCE/RPC NTLM connect auth");

    assert_ne!(client.rpc_client().transport().pipe().tree_id(), 0);
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_smb2_open_svcctl_pipe_against_configured_lab() {
    let Some((_, server, _, _, _)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let pipe_name = lab_var("MSRPCE_LAB_PIPE").unwrap_or_else(|| "svcctl".to_string());
    let transport = authenticated_transport();

    let pipe = transport
        .open_named_pipe(&server, &pipe_name)
        .expect("open lab SMB named pipe");

    assert_ne!(pipe.tree_id(), 0);
    assert_ne!(pipe.file_id().persistent, 0);
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_smb_named_pipe_builder_opens_svcctl_against_configured_lab() {
    let Some((host, server, domain, username, password)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();

    let pipe = SmbNamedPipeClient::builder()
        .host(host)
        .server(server)
        .domain(domain)
        .username(username)
        .password(password)
        .pipe("svcctl")
        .dialects([
            Dialect::Smb202,
            Dialect::Smb210,
            Dialect::Smb300,
            Dialect::Smb302,
        ])
        .connect_ntlm()
        .expect("connect to svcctl with named-pipe builder");

    assert_ne!(pipe.tree_id(), 0);
    assert_ne!(pipe.file_id().persistent, 0);
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_smb2_named_pipe_shutdown_closes_tree_and_logs_off() {
    let Some((_, server, _, _, _)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let transport = authenticated_transport();
    let pipe = transport
        .open_named_pipe(&server, "svcctl")
        .expect("open svcctl named pipe");

    let transport = pipe.shutdown().expect("shutdown SMB named pipe session");

    assert!(transport.next_message_id() >= 6);
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_smb2_ntlm_wrong_password_returns_auth_error_without_secret() {
    let Some((host, server, domain, username, password)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let stream = tcp_connect(&host, 445).expect("connect to lab SMB port 445");
    let mut transport = Smb2Transport::new(stream);
    transport
        .negotiate(&[
            Dialect::Smb202,
            Dialect::Smb210,
            Dialect::Smb300,
            Dialect::Smb302,
        ])
        .expect("SMB2 negotiate with lab server");

    let bad_password = format!("{password}-wrong");
    let mut auth =
        NtlmAuthProvider::new(&domain, &username, &bad_password).expect("create NTLM auth");
    let err = transport
        .session_setup(&server, &mut auth)
        .expect_err("wrong NTLM password must not authenticate");
    let rendered = err.to_string();

    assert!(matches!(
        err,
        SmbError::Status {
            command: Command::SessionSetup,
            status: NtStatus::LOGON_FAILURE,
        }
    ));
    assert!(!rendered.contains(&password));
    assert!(!rendered.contains(&bad_password));
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_smb2_wrong_pipe_returns_create_error() {
    let Some((_, server, _, _, _)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let mut transport = authenticated_transport();
    let tree_id = transport
        .tree_connect_ipc(&server)
        .expect("connect IPC$ for wrong-pipe test");

    let err = transport
        .create_named_pipe(tree_id, "__msrpce_missing_pipe__")
        .expect_err("missing named pipe must fail");

    assert!(matches!(
        err,
        SmbError::Status {
            command: Command::Create,
            status: NtStatus::OBJECT_NAME_NOT_FOUND,
        }
    ));
    transport
        .tree_disconnect(tree_id)
        .expect("disconnect IPC$ after wrong-pipe test");
    transport.logoff().expect("logoff after wrong-pipe test");
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_rpc_bind_wrong_uuid_returns_bind_rejection() {
    let Some((_, server, _, _, _)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let transport = authenticated_transport();
    let pipe = transport
        .open_named_pipe(&server, "svcctl")
        .expect("open svcctl named pipe");
    let rpc_transport = NcacnNpTransport::new(pipe);
    let invalid_interface = InterfaceId::new(
        Uuid::from_u128(0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff),
        1,
        0,
    );

    let err = match RpcClient::bind(rpc_transport, invalid_interface) {
        Ok(_) => panic!("invalid UUID must reject"),
        Err(err) => err,
    };

    assert!(matches!(
        err,
        RpcError::PresentationContextRejected {
            result: PresentationResultCode::ProviderRejection,
            reason: PresentationRejectReason::AbstractSyntaxNotSupported,
            ..
        }
    ));
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_rpc_bind_svcctl_over_smb_named_pipe_against_configured_lab() {
    let Some((_, server, _, _, _)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let transport = authenticated_transport();
    let pipe = transport
        .open_named_pipe(&server, "svcctl")
        .expect("open svcctl named pipe");
    let rpc_transport = NcacnNpTransport::new(pipe);
    let svcctl = InterfaceId::new(
        Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003),
        2,
        0,
    );

    let client = RpcClient::bind(rpc_transport, svcctl).expect("bind SVCCTL over ncacn_np");

    assert!(client.transport().pipe().tree_id() != 0);
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_rpc_invalid_opnum_returns_fault_after_bind() {
    let Some((_, server, _, _, _)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let transport = authenticated_transport();
    let pipe = transport
        .open_named_pipe(&server, "svcctl")
        .expect("open svcctl named pipe");
    let rpc_transport = NcacnNpTransport::new(pipe);
    let svcctl = InterfaceId::new(
        Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003),
        2,
        0,
    );
    let mut client = RpcClient::bind(rpc_transport, svcctl).expect("bind SVCCTL over ncacn_np");

    let err = client
        .call_raw(u16::MAX, &[])
        .expect_err("invalid opnum must return an RPC fault");

    assert!(matches!(err, RpcError::Fault { status } if status != 0));
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_rpc_wkssvc_get_info_typed_call_returns_application_error_response() {
    let Some((_, server, _, _, _)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let transport = authenticated_transport();
    let pipe = transport
        .open_named_pipe(&server, "wkssvc")
        .expect("open wkssvc named pipe");
    let rpc_transport = NcacnNpTransport::new(pipe);
    let wkssvc = InterfaceId::new(
        Uuid::from_u128(0x6bffd098_a112_3610_9833_46c3f87e345a),
        1,
        0,
    );
    let mut client = RpcClient::bind(rpc_transport, wkssvc).expect("bind WKSSVC over ncacn_np");

    let response: NetrWkstaGetInfoResponse = client
        .call(0, &wkssvc_get_info_request())
        .expect("WKSSVC NetrWkstaGetInfo returns an application response");

    assert_eq!(response.return_code, 5, "expected ERROR_ACCESS_DENIED");
}

#[test]
#[cfg(feature = "ntlm-sspi")]
fn live_rpc_srvsvc_get_info_with_bind_time_features_returns_application_response() {
    let Some((host, server, _, _, _)) = configured_credentials() else {
        eprintln!("skipping live lab test: MSRPCE_LAB_* credentials are not configured");
        return;
    };
    let _guard = live_lab_guard();
    let transport = authenticated_transport();
    let pipe = transport
        .open_named_pipe(&server, "srvsvc")
        .expect("open srvsvc named pipe");
    let rpc_transport = NcacnNpTransport::new(pipe);
    let srvsvc = InterfaceId::new(
        Uuid::from_u128(0x4b324fc8_1670_01d3_1278_5a47bf6ee188),
        3,
        0,
    );
    let mut client = RpcClient::bind_with_contexts(
        rpc_transport,
        vec![
            PresentationContext::new(
                0,
                srvsvc.syntax_id(),
                vec![msrpce_dcerpc::TransferSyntax::Ndr32],
            ),
            PresentationContext::bind_time_feature_negotiation(
                2,
                srvsvc.syntax_id(),
                BIND_TIME_FEATURE_SECURITY_CONTEXT_MULTIPLEXING
                    | BIND_TIME_FEATURE_KEEP_CONNECTION_ON_ORPHAN,
            ),
        ],
    )
    .expect("bind SRVSVC with bind-time feature negotiation");
    let server_unc = format!(r"\\{host}");
    let response_stub = client
        .call_raw(21, &srvsvc_get_info_stub(&server_unc, 101))
        .expect("SRVSVC NetrServerGetInfo returns an application response");
    let response: ReturnCodeResponse = Ndr::new()
        .deserialize(&response_stub)
        .expect("decode SRVSVC return code");

    assert!(
        response.return_code == 0 || response.return_code == 5,
        "expected WERR_OK or ERROR_ACCESS_DENIED, got {}",
        response.return_code
    );
}
