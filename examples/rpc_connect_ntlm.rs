use std::env;

use msrpce_dcerpc::{
    AuthLevel, InterfaceId, NcacnNpTransport, NtlmRpcAuthProvider, PresentationContext, RpcClient,
    TransferSyntax,
};
use msrpce_smb::{Dialect, SmbNamedPipeClient};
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
    let rpc_target = required_env("MSRPCE_LAB_RPC_AUTH_TARGET")?;
    let interface_uuid = required_env("MSRPCE_INTERFACE_UUID")?.parse::<Uuid>()?;
    let interface_major = required_env("MSRPCE_INTERFACE_MAJOR")?.parse::<u16>()?;
    let interface_minor = env::var("MSRPCE_INTERFACE_MINOR")
        .ok()
        .map(|value| value.parse::<u16>())
        .transpose()?
        .unwrap_or(0);

    let pipe = SmbNamedPipeClient::builder()
        .host(host)
        .server(server)
        .domain(domain.clone())
        .username(username.clone())
        .password(password.clone())
        .pipe(pipe_name)
        .dialects([
            Dialect::Smb202,
            Dialect::Smb210,
            Dialect::Smb300,
            Dialect::Smb302,
        ])
        .connect_ntlm()?;

    let interface = InterfaceId::new(interface_uuid, interface_major, interface_minor);
    let contexts = vec![PresentationContext::new(
        0,
        interface.syntax_id(),
        vec![TransferSyntax::Ndr32],
    )];
    let auth = NtlmRpcAuthProvider::new(&domain, &username, &password)?
        .with_auth_level(AuthLevel::Connect);

    let rpc_transport = NcacnNpTransport::new(pipe);
    let _client = RpcClient::bind_with_auth_provider(rpc_transport, contexts, &rpc_target, auth)?;

    Ok(())
}
