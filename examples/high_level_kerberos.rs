use std::env;

use msrpce_dcerpc::InterfaceId;
use msrpce_smb::{NcacnNpClient, RpcAuth};
use uuid::Uuid;

fn required_env(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    env::var(name).map_err(|_| format!("{name} is required").into())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host = required_env("MSRPCE_LAB_HOST")?;
    let server = required_env("MSRPCE_LAB_SERVER")?;
    let pipe_name = required_env("MSRPCE_LAB_PIPE")?;
    let rpc_target = required_env("MSRPCE_LAB_RPC_AUTH_TARGET")?;
    let interface_uuid = required_env("MSRPCE_INTERFACE_UUID")?.parse::<Uuid>()?;
    let interface_major = required_env("MSRPCE_INTERFACE_MAJOR")?.parse::<u16>()?;
    let interface_minor = env::var("MSRPCE_INTERFACE_MINOR")
        .ok()
        .map(|value| value.parse::<u16>())
        .transpose()?
        .unwrap_or(0);

    let interface = InterfaceId::new(interface_uuid, interface_major, interface_minor);
    let _client = NcacnNpClient::builder()
        .host(host)
        .server(server)
        .pipe(pipe_name)
        .kerberos()
        .rpc_auth(RpcAuth::KerberosConnect)
        .rpc_auth_target(rpc_target)
        .bind(interface)?;

    Ok(())
}
