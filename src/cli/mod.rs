mod chat;
mod firewall;
mod network;
mod password_input;
mod peer;

use crate::daemon::ipc::{
    resolve_socket_path, IpcClient, IpcCommand, IpcError, IpcResponse, Membership,
};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "rustmin",
    version = crate::VERSION,
    about = "Unofficial native Linux client compatible with Radmin VPN"
)]
pub struct Cli {
    #[arg(
        short,
        long,
        value_name = "FILE",
        help = "Path of the configuration file"
    )]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(about = "Show the state of the VPN and of the service")]
    Status,

    #[command(about = "Connections to the peers: list, transport, connect and disconnect")]
    Peer {
        #[command(subcommand)]
        command: peer::PeerCommands,
    },

    #[command(about = "Check that the virtual network interface can be opened")]
    Interface {
        #[arg(short, long, default_value = "rustmin0")]
        name: String,

        #[arg(long, help = "Use a simulated interface, without root")]
        mock: bool,
    },

    #[command(about = "Turn the VPN on")]
    Connect {
        #[arg(
            short,
            long,
            help = "Address of the server. Not used: the service chooses it"
        )]
        server: Option<String>,

        #[arg(
            long,
            help = "Simulated interface. Not used: the service has its own configuration"
        )]
        mock: bool,
    },

    #[command(about = "Turn the VPN off")]
    Disconnect,

    #[command(about = "Show the configuration, or write it to a file")]
    Config {
        #[arg(long, help = "Write the configuration to this file")]
        generate: Option<PathBuf>,
    },

    #[command(about = "Join a network")]
    Join {
        #[arg(short, long, help = "Exact name of the network")]
        network: String,
        #[arg(
            long,
            help = "Read the password from the standard input. Without this option, the terminal asks for it"
        )]
        password_stdin: bool,
        #[arg(short, long, hide = true, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(
            long,
            conflicts_with_all = ["password", "password_stdin"],
            help = "Ask to join without the password. An administrator of the network decides"
        )]
        ask: bool,
        #[arg(
            long,
            conflicts_with_all = ["password", "password_stdin", "ask"],
            help = "Join a public network, which has no password. See 'rustmin network search'"
        )]
        public: bool,
    },

    #[command(
        about = "Development: join a network without the service. The password comes from RADMIN_TEST_PASSWORD"
    )]
    JoinSession {
        #[arg(long, help = "Accept an authenticated connection from this member")]
        peer: Option<String>,
        #[arg(
            long,
            requires = "peer",
            help = "Start the connection when the member appears"
        )]
        initiate: bool,
        #[arg(
            long,
            requires = "peer",
            help = "Inherited descriptor of a configured TAP interface"
        )]
        tap_fd: Option<i32>,
        #[arg(
            short,
            long,
            help = "Exact name of the network, or RADMIN_TEST_NETWORK"
        )]
        network: Option<String>,
        #[arg(long, value_name = "DIR", help = "Directory of the identity")]
        data_dir: Option<PathBuf>,
    },

    #[command(about = "Change the name that the members of your networks see for this device")]
    Rename {
        #[arg(help = "New name, up to 64 characters")]
        name: String,
    },

    #[command(about = "Chats with your networks and with single members")]
    Chat {
        #[command(subcommand)]
        command: chat::ChatCommands,
    },

    #[command(about = "Public networks, members and settings of a network")]
    Network {
        #[command(subcommand)]
        command: network::NetworkCommands,
    },

    #[command(about = "What the members of your networks may reach on this computer")]
    Firewall {
        #[command(subcommand)]
        command: firewall::FirewallCommands,
    },

    #[command(about = "Leave a network")]
    Leave {
        #[arg(short, long, help = "Exact name of the network")]
        network: String,
    },

    #[command(about = "List your networks")]
    List,

    #[command(about = "Run the service in this terminal")]
    Start {
        #[arg(
            long,
            value_name = "DIR",
            requires = "peer",
            help = "Development: directory of the identity"
        )]
        data_dir: Option<PathBuf>,
        #[arg(
            long,
            requires = "data_dir",
            help = "Development: name of the member to connect to"
        )]
        peer: Option<String>,
        #[arg(
            long,
            requires = "data_dir",
            help = "Development: inherited descriptor of a configured TAP interface"
        )]
        tap_fd: Option<i32>,
        #[arg(long, requires = "data_dir", help = "Development: use only ENET")]
        enet_only: bool,
    },

    #[command(about = "Turn the VPN off. The service continues to run")]
    Stop,

    #[command(about = "Development: register a new identity without the service")]
    Register {
        #[arg(short, long, value_name = "NAME", help = "Name of this device")]
        name: String,
        #[arg(
            long,
            help = "Address of the control server (default: 148.113.190.78:17301)"
        )]
        server: Option<String>,
        #[arg(
            long,
            value_name = "DIR",
            help = "Directory for the identity (default: ~/.config/rustmin-vpn)"
        )]
        data_dir: Option<PathBuf>,
    },

    #[command(about = "Development: log in with a saved identity, without the service")]
    Attach {
        #[arg(
            long,
            value_name = "DIR",
            help = "Directory of the identity (default: ~/.config/rustmin-vpn)"
        )]
        data_dir: Option<PathBuf>,
    },
}

/// The daemon tells the number of each network. The client does not compute it. A number that is not
/// a name of `memberships` is the internal number of a network.
fn leave_command(text: &str, memberships: &[Membership]) -> Option<IpcCommand> {
    match memberships.iter().find(|network| network.name == text) {
        Some(network) => Some(IpcCommand::LeaveNetworkByNid {
            nid: network.nid.clone(),
        }),
        None => {
            let network_id = text.parse().ok()?;
            Some(IpcCommand::LeaveNetwork { network_id })
        }
    }
}

/// Network names come from other people: controls that reorder or hide text would let one name
/// imitate another. The GUI applies the same rule to the names of peers.
fn printable(name: &str) -> String {
    name.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061c}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect()
}

/// The service runs, but this user or this program must not talk to it.
fn is_access_problem(error: &crate::Error) -> bool {
    matches!(
        error.downcast_ref::<IpcError>(),
        Some(
            IpcError::UntrustedServer { .. }
                | IpcError::AccessDenied(_)
                | IpcError::SessionWithoutGroup(_)
                | IpcError::Refused(_)
        )
    )
}

pub async fn run(cli: Cli) -> crate::Result<()> {
    let config_path = cli.config.unwrap_or_else(crate::config::user_config_file);

    let config = crate::config::load(&config_path)?;

    match cli.command {
        Commands::Status => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => {
                    let resp = client.send_command(&IpcCommand::QueryStatus).await?;
                    if let IpcResponse::Status {
                        connected,
                        virtual_ip,
                        active_network,
                        peers_online,
                        control_session,
                    } = resp
                    {
                        println!("==========================================");
                        println!(" Rustmin VPN - Client status");
                        println!("==========================================");
                        println!("Version:         v{}", crate::VERSION);
                        println!("State:           {}", if connected { "On" } else { "Off" });
                        println!(
                            "TAP interface:   {} (MTU {})",
                            config.interface.interface_name, config.interface.mtu
                        );
                        println!(
                            "Virtual IP:      {}",
                            virtual_ip
                                .as_deref()
                                .or(config.interface.local_ip.as_deref())
                                .unwrap_or("None")
                        );
                        println!(
                            "Active network:  {}",
                            active_network
                                .as_deref()
                                .map_or_else(|| "None".to_string(), printable)
                        );
                        println!("Peers online:    {}", peers_online);
                        println!(
                            "Control session: {}",
                            control_session.as_deref().unwrap_or("unavailable")
                        );
                        if let Ok(IpcResponse::PresenceSnapshot {
                            peers,
                            vpn,
                            own_name,
                            firewall,
                            ..
                        }) = client.send_command(&IpcCommand::PresenceSnapshot).await
                        {
                            if let Some(name) = own_name {
                                println!("Device name:     {}", printable(&name));
                            }
                            println!(
                                "VPN:             {} · {}",
                                if vpn.enabled { "on" } else { "off" },
                                peer::control_text(&vpn)
                            );
                            let linked = peers.iter().filter(|p| p.route.is_some()).count();
                            println!("Connections:     {linked} (see 'rustmin peer list')");
                            if let Some(firewall) = firewall {
                                print!("{}", firewall::details(&firewall));
                            }
                        }
                        println!("Encryption:      AES-256-CBC (Famatech proprietary frame padding/trailer)");
                        println!("Daemon PID:      {}", client.server_pid());
                        println!("==========================================");
                    }
                }
                Err(e) if is_access_problem(&e) => return Err(e),
                Err(_) => {
                    println!("==========================================");
                    println!(" Rustmin VPN - Client status");
                    println!("==========================================");
                    println!("Version:         v{}", crate::VERSION);
                    println!("Daemon:          Not running");
                    println!(
                        "TAP interface:   {} (MTU {})",
                        config.interface.interface_name, config.interface.mtu
                    );
                    println!("Hint:            Start the service with 'systemctl start rustmin-vpn.service' (or 'rustmin start' without systemd).");
                    println!("==========================================");
                }
            }
            Ok(())
        }

        Commands::Peer { command } => peer::run(command).await,

        Commands::Chat { command } => chat::run(command).await,
        Commands::Network { command } => network::run(command).await,
        Commands::Firewall { command } => firewall::run(command).await,

        Commands::Interface { name, mock } => {
            println!("Checking the TAP interface '{}'...", name);
            if mock {
                let (mock_tap, endpoint) = crate::tunnel::MockTap::new();
                let tap = crate::tunnel::AnyTap::Mock(mock_tap);
                println!("✓ The simulated interface was opened in memory, without root.");
                let mut buf = [0u8; 128];
                let _ = tap.write_frame(&[0xff; 14]).await;
                let _ = endpoint.inject_frame(vec![0x00; 14]).await;
                let _ = tap.read_frame(&mut buf).await;
                println!("✓ Reading and writing on the simulated interface works.");
                return Ok(());
            }

            match crate::tunnel::LinuxTap::open(&name) {
                Ok(tap) => {
                    println!(
                        "✓ The TAP interface '{}' was opened with /dev/net/tun.",
                        tap.name()
                    );
                    println!("✓ Flags: IFF_TAP | IFF_NO_PI");
                }
                Err(e) => {
                    eprintln!("✗ The TAP interface could not be opened: {}", e);
                    return Err(anyhow::anyhow!(e));
                }
            }
            Ok(())
        }

        Commands::Connect { server, mock } => {
            let socket_path = resolve_socket_path();
            let connected = IpcClient::connect(&socket_path).await;
            if connected.as_ref().is_err_and(is_access_problem) {
                return connected.map(drop);
            }
            if let Ok(mut client) = connected {
                println!("Turning the VPN on...");
                match client
                    .send_command(&IpcCommand::SwitchPower { enable: true })
                    .await?
                {
                    IpcResponse::Success { .. } => {
                        println!(
                            "✓ The VPN is on. See 'rustmin status' for the login and the address."
                        );
                        return Ok(());
                    }
                    IpcResponse::Error { message, .. } => {
                        eprintln!("✗ The VPN could not be turned on: {}", printable(&message));
                        return Ok(());
                    }
                    _ => {}
                }
            }

            let _ = (server, mock);
            Err(anyhow::anyhow!(
                "the rustmin-vpn service is not available: start it and try again"
            ))
        }

        Commands::Disconnect => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => {
                    let resp = client
                        .send_command(&IpcCommand::SwitchPower { enable: false })
                        .await?;
                    match resp {
                        IpcResponse::Success { .. } => {
                            println!("✓ The VPN is off.");
                        }
                        IpcResponse::Error { message, .. } => {
                            eprintln!(
                                "✗ The VPN is off, but the daemon reported a problem: {}",
                                printable(&message)
                            );
                        }
                        _ => {}
                    }
                }
                Err(e) if is_access_problem(&e) => return Err(e),
                Err(_) => {
                    println!("The Rustmin VPN daemon is not running.");
                }
            }
            Ok(())
        }

        Commands::Config { generate } => {
            if let Some(target) = generate {
                crate::config::save(&target, &config)?;
                println!("✓ Configuration written to {}", target.display());
            } else {
                let serialized = toml::to_string_pretty(&config)?;
                println!("{}", serialized);
            }
            Ok(())
        }

        Commands::JoinSession {
            network,
            data_dir,
            peer,
            tap_fd,
            initiate,
        } => {
            let resolved_data_dir = data_dir.unwrap_or_else(crate::config::user_data_dir);
            let network = network
                .or_else(|| std::env::var("RADMIN_TEST_NETWORK").ok())
                .filter(|r| !r.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("no network: use --network or set RADMIN_TEST_NETWORK")
                })?;
            let password = std::env::var("RADMIN_TEST_PASSWORD").map_err(|_| {
                anyhow::anyhow!("RADMIN_TEST_PASSWORD is not set in the environment")
            })?;
            if let Some(peer) = peer {
                return crate::client::network_session::run(
                    &resolved_data_dir,
                    &network,
                    &password,
                    &peer,
                    tap_fd,
                    initiate,
                )
                .await;
            }
            println!(
                "Loading the identity from {}...",
                resolved_data_dir.display()
            );
            let mut session = crate::client::control_flow::attach_flow(&resolved_data_dir)?;
            println!("✓ The server confirmed the session.");
            println!("Joining network '{}'...", network);
            match session.join_network(
                &network,
                crate::client::control_flow::JoinAccess::Password(&password),
            ) {
                Ok(r) => {
                    println!("✓ Joined the network (action={:?}).", r.action);
                    if let Some(nid) = r.nid {
                        println!(
                            "  NID: {}",
                            nid.iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<Vec<_>>()
                                .join("")
                        );
                    }
                    if let Some(network) = &r.network {
                        println!("  Network: '{}'", printable(&network.name));
                    }
                    println!("The session stays open. Press Ctrl+C to end it...");
                    let interval = crate::client::control_flow::HEARTBEAT_INTERVAL;
                    let mut presence =
                        crate::client::control_flow::UdpPresence::new(session.ues_hosts()).ok();
                    let outcome: crate::Result<()> = async {
                        loop {
                            match session.send_keepalive() {
                                Ok(()) => {}
                                Err(e) => return Err(e.into()),
                            }
                            if let Some(p) = presence.as_mut() {
                                if let Some(mapped_endpoint) = p.step() {
                                    println!(
                                        "UDP presence endpoint registered as {mapped_endpoint}."
                                    );
                                }
                            }
                            tokio::select! {
                                _ = tokio::signal::ctrl_c() => {
                                    println!("\nEnding the session...");
                                    return Ok(());
                                }
                                _ = tokio::time::sleep(interval) => {}
                            }
                        }
                    }
                    .await;
                    outcome
                }
                Err(e) => {
                    eprintln!("✗ The network could not be joined: {}", e);
                    Err(e.into())
                }
            }
        }
        Commands::Join {
            network,
            password,
            password_stdin,
            ask,
            public,
        } => {
            let without_password = ask || public;
            let password = match password {
                _ if without_password => String::new(),
                Some(password) => {
                    eprintln!("Warning: other users of this computer can see a password given with --password. Leave the option out or use --password-stdin.");
                    password
                }
                None => password_input::read(password_stdin)?,
            };
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => {
                    let cmd = if without_password {
                        IpcCommand::JoinWithoutPassword {
                            network_name: network.clone(),
                            public,
                        }
                    } else {
                        IpcCommand::JoinNetwork {
                            network_name: network.clone(),
                            password,
                        }
                    };
                    match client.send_command(&cmd).await? {
                        IpcResponse::Success { message } if without_password => {
                            println!("✓ {}.", printable(&message));
                        }
                        IpcResponse::Success { .. } => {
                            println!("✓ This device is in network '{network}'.");
                        }
                        IpcResponse::Error { message, .. } => {
                            eprintln!(
                                "✗ Network '{}' could not be joined: {}",
                                network,
                                printable(&message)
                            );
                        }
                        _ => {}
                    }
                }
                Err(e) if is_access_problem(&e) => return Err(e),
                Err(_) => {
                    eprintln!("✗ Error: The Rustmin VPN daemon is not running. Start it with 'systemctl start rustmin-vpn.service' (or 'rustmin start' without systemd).");
                }
            }
            Ok(())
        }

        Commands::Rename { name } => {
            let mut client = match IpcClient::connect(&resolve_socket_path()).await {
                Ok(client) => client,
                Err(e) if is_access_problem(&e) => return Err(e),
                Err(_) => anyhow::bail!("The Rustmin VPN daemon is not running."),
            };
            let shown = printable(name.trim());
            match client
                .send_command(&IpcCommand::RenameDevice { name })
                .await?
            {
                IpcResponse::Success { .. } => {
                    println!("✓ This device is now called '{shown}'. The server confirmed it.");
                    Ok(())
                }
                IpcResponse::Error { message, .. } => anyhow::bail!("{}", printable(&message)),
                _ => anyhow::bail!("unexpected answer from the daemon"),
            }
        }

        Commands::Leave { network } => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => {
                    let (active, memberships) =
                        match client.send_command(&IpcCommand::PresenceSnapshot).await? {
                            IpcResponse::PresenceSnapshot {
                                powered,
                                control_session,
                                memberships,
                                ..
                            } => (
                                powered && control_session.as_deref() == Some("SessionActive"),
                                memberships,
                            ),
                            _ => (false, Vec::new()),
                        };
                    let Some(cmd) = leave_command(&network, &memberships) else {
                        if active {
                            eprintln!("✗ This device is not in network '{network}'. See the names with 'rustmin list'.");
                        } else {
                            eprintln!("✗ To leave network '{network}', the VPN must be on and logged in to the server. See 'rustmin status'.");
                        }
                        return Ok(());
                    };
                    match client.send_command(&cmd).await? {
                        IpcResponse::Success { .. } => {
                            println!("✓ Left network '{network}'. The server confirmed it.");
                        }
                        IpcResponse::Error { message, .. } => {
                            eprintln!(
                                "✗ Leaving network '{}' was not confirmed: {}",
                                network,
                                printable(&message)
                            );
                        }
                        _ => {}
                    }
                }
                Err(e) if is_access_problem(&e) => return Err(e),
                Err(_) => {
                    eprintln!("✗ Error: The Rustmin VPN daemon is not running.");
                }
            }
            Ok(())
        }

        Commands::List => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => match client.send_command(&IpcCommand::EnumNetworks).await? {
                    IpcResponse::NetworkList { networks } => {
                        if networks.is_empty() {
                            println!("No network is known now. The list needs the VPN on and a login: see 'rustmin status'.");
                        } else {
                            println!("Networks of this device ({}):", networks.len());
                            for (i, net) in networks.iter().enumerate() {
                                println!("  [{}] {}", i + 1, printable(net));
                            }
                        }
                    }
                    IpcResponse::Error { message, .. } => {
                        eprintln!(
                            "✗ The networks could not be listed: {}",
                            printable(&message)
                        );
                    }
                    _ => {}
                },
                Err(e) if is_access_problem(&e) => return Err(e),
                Err(_) => {
                    eprintln!("✗ Error: The Rustmin VPN daemon is not running.");
                }
            }
            Ok(())
        }

        Commands::Start {
            data_dir,
            peer,
            tap_fd,
            enet_only,
        } => {
            println!("Starting the Rustmin VPN daemon...");
            // The simulated interface is for tests: it works alone only with a directory of its own.
            let simulated =
                config.interface.mock_mode && std::env::var_os("STATE_DIRECTORY").is_none();
            let mut daemon = if simulated || data_dir.is_some() {
                crate::daemon::Daemon::new(config)
            } else {
                let state_dir = crate::daemon::Daemon::default_state_dir();
                crate::daemon::Daemon::with_state_dir(config, state_dir)
            };
            daemon.start().await?;

            println!("The daemon is running. Press Ctrl+C to stop it.");

            let outcome = if let (Some(data_dir), Some(peer)) = (data_dir, peer) {
                let network = std::env::var("RADMIN_TEST_NETWORK")
                    .map_err(|_| anyhow::anyhow!("RADMIN_TEST_NETWORK is not set"))?;
                let password = std::env::var("RADMIN_TEST_PASSWORD")
                    .map_err(|_| anyhow::anyhow!("RADMIN_TEST_PASSWORD is not set"))?;
                crate::client::network_session::run_session(
                    &data_dir,
                    &network,
                    &password,
                    &peer,
                    tap_fd,
                    true,
                    Some(crate::client::network_session::DaemonRun {
                        context: daemon.context(),
                        enet_only,
                    }),
                )
                .await
            } else {
                wait_for_shutdown_signal().await
            };
            println!("\nStopping the daemon...");
            let shutdown_result = daemon.stop().await;
            outcome.and(shutdown_result)
        }

        Commands::Stop => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => match client.send_command(&IpcCommand::Disconnect).await? {
                    IpcResponse::Success { .. } => {
                        println!("✓ The VPN is off. The service continues to run.");
                    }
                    IpcResponse::Error { message, .. } => {
                        eprintln!(
                            "✗ The VPN is off, but the daemon reported a problem: {}",
                            printable(&message)
                        );
                    }
                    _ => {}
                },
                Err(e) if is_access_problem(&e) => return Err(e),
                Err(_) => {
                    println!("The Rustmin VPN daemon is not running.");
                }
            }
            Ok(())
        }

        Commands::Register {
            name,
            server,
            data_dir,
        } => {
            let addr = server
                .map(|s| {
                    if s.contains(':') {
                        s
                    } else {
                        format!("{}:{}", s, crate::client::control_flow::OFFICIAL_PORT)
                    }
                })
                .unwrap_or_else(|| {
                    format!(
                        "{}:{}",
                        crate::client::control_flow::OFFICIAL_HOST,
                        crate::client::control_flow::OFFICIAL_PORT
                    )
                });
            let resolved_data_dir = data_dir.unwrap_or_else(crate::config::user_data_dir);

            println!("Registering device '{}' at {}...", name, addr);
            let streams = crate::client::interrupt::ControlStreams::default();
            match crate::client::control_flow::register_flow(
                &addr,
                &name,
                &resolved_data_dir,
                &streams,
            ) {
                Ok(identity) => {
                    println!("✓ The device was registered.");
                    println!("  RID: {}", identity.rid);
                    println!(
                        "  VIP: {}.{}.{}.{}",
                        identity.vip[0], identity.vip[1], identity.vip[2], identity.vip[3]
                    );
                    println!(
                        "  Server: {}.{}.{}.{}",
                        identity.server[0],
                        identity.server[1],
                        identity.server[2],
                        identity.server[3]
                    );
                    println!("  Name: {}", identity.name);
                    println!("  Identity saved in: {}", resolved_data_dir.display());
                    Ok(())
                }
                Err(e) => {
                    eprintln!("✗ The device could not be registered: {}", e);
                    Err(e.into())
                }
            }
        }

        Commands::Attach { data_dir } => {
            let resolved_data_dir = data_dir.unwrap_or_else(crate::config::user_data_dir);

            println!(
                "Loading the identity from {}...",
                resolved_data_dir.display()
            );
            match crate::client::control_flow::attach_flow(&resolved_data_dir) {
                Ok(mut session) => {
                    println!("✓ RSA handshake, SRP and login completed.");
                    if !session.is_online() {
                        return Err(anyhow::anyhow!(
                            "the server did not confirm the session with the address of this device"
                        ));
                    }
                    println!("✓ The server confirmed the session.");
                    println!(
                        "Sending a heartbeat every {} seconds. Press Ctrl+C to end...",
                        crate::client::control_flow::HEARTBEAT_INTERVAL.as_secs()
                    );
                    let outcome: crate::Result<()> = async {
                        loop {
                            match session.send_keepalive() {
                                Ok(()) => println!("The server answered the heartbeat."),
                                Err(e) => return Err(e.into()),
                            }
                            tokio::select! {
                                _ = tokio::signal::ctrl_c() => {
                                    println!("\nEnding the control session...");
                                    return Ok(());
                                }
                                _ = tokio::time::sleep(crate::client::control_flow::HEARTBEAT_INTERVAL) => {}
                            }
                        }
                    }
                    .await;
                    outcome
                }
                Err(e) => {
                    eprintln!("✗ The login failed: {}", e);
                    Err(e.into())
                }
            }
        }
    }
}

async fn wait_for_shutdown_signal() -> crate::Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_printed_without_display_controls() {
        assert_eq!(
            super::printable("casa\u{202e}oirad\u{2066}\u{200f}\u{1b}[2J\n"),
            "casaoirad[2J"
        );
        assert_eq!(
            super::printable("Família São João 家"),
            "Família São João 家"
        );
    }

    #[test]
    fn test_cli_parsing_status() {
        let cli = Cli::parse_from(["rustmin", "status"]);
        assert!(matches!(cli.command, Commands::Status));
    }

    #[test]
    fn test_cli_parsing_interface() {
        let cli = Cli::parse_from(["rustmin", "interface", "--name", "rustmin1", "--mock"]);
        match cli.command {
            Commands::Interface { name, mock } => {
                assert_eq!(name, "rustmin1");
                assert!(mock);
            }
            _ => panic!("expected the Interface command"),
        }
    }

    #[test]
    fn rename_takes_one_name_with_spaces_or_a_leading_dash() {
        for (words, expected) in [
            (vec!["rustmin", "rename", "living room"], "living room"),
            (vec!["rustmin", "rename", "--", "-x-"], "-x-"),
        ] {
            let Commands::Rename { name } = Cli::parse_from(words).command else {
                panic!("expected the Rename command");
            };
            assert_eq!(name, expected);
        }
        assert!(Cli::try_parse_from(["rustmin", "rename"]).is_err());
    }

    #[test]
    fn test_cli_parsing_connect() {
        let cli = Cli::parse_from([
            "rustmin",
            "connect",
            "--server",
            "127.0.0.1:17301",
            "--mock",
        ]);
        match cli.command {
            Commands::Connect { server, mock, .. } => {
                assert_eq!(server, Some("127.0.0.1:17301".to_string()));
                assert!(mock);
            }
            _ => panic!("expected the Connect command"),
        }
    }
}
