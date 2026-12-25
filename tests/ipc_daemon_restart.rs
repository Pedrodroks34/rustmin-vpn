use anyhow::Result;
use rustmin_vpn::config::Config;
use rustmin_vpn::daemon::{
    ipc::{IpcClient, IpcCommand, IpcResponse},
    Daemon,
};
use serde_json::Value;
use std::{path::Path, time::Duration};

async fn connect(path: &Path) -> Result<IpcClient> {
    Ok(tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(client_conn) = IpcClient::connect(path).await {
                break client_conn;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?)
}

async fn snapshot(client: &mut IpcClient) -> Result<Value> {
    let reply = client.send_command(&IpcCommand::PresenceSnapshot).await?;
    let value = serde_json::to_value(reply)?;
    Ok(value["PresenceSnapshot"].clone())
}

#[tokio::test]
async fn ipc_loss_and_restart_discard_previous_session() -> Result<()> {
    let socket = std::env::temp_dir().join(format!("rustmin-restart-{}.sock", std::process::id()));
    let mut config = Config::default();
    config.interface.mock_mode = true;
    let mut daemon = Daemon::new(config.clone()).with_ipc_socket(socket.clone());
    daemon.start().await?;
    let mut client = connect(&socket).await?;
    let up = client
        .send_command(&IpcCommand::SwitchPower { enable: true })
        .await?;
    assert!(matches!(up, IpcResponse::Success { .. }));
    let before = snapshot(&mut client).await?;
    assert_eq!(before["powered"], true);
    assert!(before["virtual_ip"].is_string());
    assert_eq!(before["peers"], serde_json::json!([]));

    daemon.stop().await?;
    assert!(IpcClient::connect(&socket).await.is_err());
    let old = tokio::time::timeout(Duration::from_secs(2), snapshot(&mut client)).await?;
    assert!(old.is_err(), "the earlier IPC still returned a snapshot");
    drop(client);

    let mut restarted = Daemon::new(config).with_ipc_socket(socket.clone());
    restarted.start().await?;
    let mut client = connect(&socket).await?;
    let after = snapshot(&mut client).await?;
    assert_eq!(after["peers"], serde_json::json!([]));
    assert_eq!(after["powered"], false);
    assert!(after["virtual_ip"].is_null());
    assert!(after["active_network"].is_null());
    drop(client);
    restarted.stop().await?;

    println!("IPC before={before} after={after}");
    Ok(())
}
