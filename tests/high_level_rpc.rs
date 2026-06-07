use msrpce_dcerpc::InterfaceId;
use msrpce_smb::{NcacnNpClient, RpcAuth};
use uuid::Uuid;

fn svcctl() -> InterfaceId {
    InterfaceId::new(
        Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003),
        2,
        0,
    )
}

#[test]
fn high_level_builder_requires_auth_mode() {
    let err = NcacnNpClient::builder()
        .host("127.0.0.1")
        .server("DC01")
        .pipe("svcctl")
        .bind(svcctl())
        .err()
        .expect("bind should fail before network without SMB auth");

    assert!(err
        .to_string()
        .contains("ncacn_np high-level client requires SMB auth"));
}

#[cfg(feature = "ntlm-sspi")]
#[test]
fn high_level_ntlm_builder_requires_pipe_before_network_connect() {
    let err = NcacnNpClient::builder()
        .host("127.0.0.1")
        .server("DC01")
        .ntlm("LAB", "Administrator", "password")
        .rpc_auth(RpcAuth::NtlmConnect)
        .bind(svcctl())
        .err()
        .expect("bind should fail before network without pipe");

    assert!(err.to_string().contains("requires a pipe"));
}

#[cfg(feature = "kerberos-gssapi")]
#[test]
fn high_level_kerberos_connect_requires_rpc_target() {
    let err = NcacnNpClient::builder()
        .host("127.0.0.1")
        .server("dc01.lab.local")
        .pipe("svcctl")
        .kerberos()
        .rpc_auth(RpcAuth::KerberosConnect)
        .bind(svcctl())
        .err()
        .expect("bind should fail before network without RPC auth target");

    assert!(err.to_string().contains("requires an RPC auth target"));
}
