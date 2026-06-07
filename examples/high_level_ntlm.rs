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
    let domain = required_env("MSRPCE_LAB_DOMAIN")?;
    let username = required_env("MSRPCE_LAB_USERNAME")?;
    let password = required_env("MSRPCE_LAB_PASSWORD")?;
    let pipe_name = required_env("MSRPCE_LAB_PIPE")?;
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
        .ntlm(domain, username, password)
        .rpc_auth(RpcAuth::NtlmConnect)
        .bind(interface)?;

    Ok(())
}
