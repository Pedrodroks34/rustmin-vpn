# Architecture

Rustmin VPN is three programs built from two Rust crates.

| Program | Source | Runs as | Task |
|---|---|---|---|
| Daemon | root crate, `rustmin-vpn` | user `rustmin-vpn`, with `CAP_NET_ADMIN` only | Talks to the official service and to other peers. Owns the virtual network interface |
| CLI | same binary as the daemon | the desktop user | Sends commands to the daemon |
| GUI | `gui/`, crate `rustmin-gui` | the desktop user | Shows the state of the daemon and sends commands |

The package installs the first binary as `rustmin` and the second as `rustmin-gui`. Up to package 0.1.0-7 the technical names started with `radmin-vpn` and the virtual interface was `radmin0`. Up to package 0.1.0-13 the socket was `gui.sock`, and the variables were `RADMIN_SOCKET` and `RADMIN_IPC_GROUP`. The old names are not read any more. The variables for tests and debugging still start with `RADMIN_`.

```text
 GUI ---+                                  +--- official service (TCP)
        +-- Unix socket (JSON) -- daemon --+--- peers: UDP with ENET, direct TCP
 CLI ---+                           |      +--- relay of the official service (TCP)
                                    |
                               TAP rustmin0  <--> Linux network stack
```

## Local interface (IPC)

- The socket is `/run/rustmin-vpn/daemon.sock`. `RUSTMIN_SOCKET` can replace the path.
- `RUSTMIN_IPC_GROUP` names the group that may use the socket. The systemd unit sets it to `rustmin-vpn`, which is also the group of the service. Another group must also be the `Group=` of the unit: the service has no right to change the group of a file. Without it, only root and the account of the daemon have access.
- The daemon reads the user id of the caller from the kernel. It serves root, its own account and members of the group `rustmin-vpn`. It closes every other connection before it reads any data.
- The CLI and the GUI also check the server. They send nothing unless it runs as root, as `rustmin-vpn` or as the same user.
- After a short handshake, commands and answers are JSON. Some command and field names are in Portuguese, such as `EstadoPlano`. They are a compatibility contract between the three programs. Do not rename them on one side only.
- The texts in the answers are in English. The GUI translates them when its language is Portuguese. It shows a text that it does not know as it is.
- The daemon limits the number of clients, the size of a command and the time a client may take.

The code is in `src/daemon/ipc.rs`, `gui/src/backend/client.rs` and `gui/src/backend/trust.rs`.

## Daemon

`src/daemon/mod.rs` coordinates the parts below.

| Part | Modules |
|---|---|
| Control session: registration, login, join, leave, heartbeat | `client/control_flow.rs`, `client/identity.rs`, `session/secure_session.rs`, `protocol/control.rs`, `protocol/tlv.rs` |
| Choice of transport for a peer | `orchestration/` |
| Peer handshake and link | `peer/channel.rs`, `peer/link.rs`, `peer/secret.rs` |
| Transports | `peer/direct_tcp.rs`, `peer/direct_udp.rs`, `transport/enet_channel.rs`, `transport/enet_adapter.rs`, `relay/tcp.rs` |
| Public address discovery (UES) | `nat/ues.rs` |
| Record encryption | `crypto/record_cipher.rs`, `session/secure_session.rs` |
| Data plane | `datapath.rs`, `ethernet.rs` |
| Virtual interface | `tunnel/tap.rs`, `tunnel/netlink.rs` |
| Firewall of the virtual interface | `firewall.rs`, `daemon/firewall.rs` |

Frames have one way to the wire: `PeerChannel` in `peer/channel.rs`. A transport carries sealed records and has no cipher of its own. `tests/security_single_cipher_path.rs` fails if a file of the live path refers to one.

Some code is not part of the running product. `discovery/` holds only a part of the configuration file, `session/secure_session.rs` also contains the server side for tests, and `client/network_session.rs` serves tests and development commands.

### Power, login and join

1. The daemon keeps the choice of the user, on or off, in `state.json`. After a restart of the service it turns the VPN on again if it was on. A missing or damaged file means off.
2. Turning the VPN on starts the control session, also without a frontend. A device without an identity is registered first. The identity is saved in the state directory.
3. The daemon sets the firewall rules and then creates the TAP interface `rustmin0` with the address from the identity. The virtual network is `26.0.0.0/8`. The IPv6 address is made from the IPv4 address, with the prefix `fdfd::/64`.
4. The official service remembers the networks of the device and lists them at the login. The user types a password only to join a network. It stays in memory only.
5. If the control session is lost while the VPN is on, the daemon logs in again with growing pauses of about 30 to 45 seconds at most. It joins a network again only if the service no longer lists it and the password is still in memory.
6. Turning the VPN off stops forwarding first. It then removes the links, the interface, the memberships and the passwords from memory.

If the virtual interface cannot be opened or a read from it fails, the daemon opens it again with growing pauses, as long as the user wants the VPN on. This also covers an interface that another program deleted.

### Membership and revocation

The roster from the official service decides who may exchange traffic with this device. A link needs three things: an offer from the service, a completed peer handshake with the secret of that offer, and a current shared membership. The data plane refuses every peer that was not admitted as a member. Each admission and each removal has its own number, so work that began before a removal stays refused, also if the member comes back. When a membership ends, the daemon removes the link and discards its queued frames. An offer expires after 120 seconds. An offer from an older control session is refused.

A removal that the service announces is applied at once. If a later list only leaves a member out, the daemon logs in again and uses the new list. It does this at most once per minute, or once per 10 minutes if such a list was incomplete before. Members that no session confirmed for one hour lose their access.

A device can also ask to join without the password. The list then has it in the role of an applicant. An applicant is not a member: it gets no link and no traffic until an administrator accepts it. The same holds for this device while it waits.

An administrator can accept, remove, promote, demote and mute members, change the settings of a network and delete it. The daemon sends the request, and the official service decides. The state of the daemon changes only when the service says so.

The GUI does not decide any of this. It shows what the daemon reports.

### Firewall

`src/firewall.rs` writes the rules to nftables through netlink, because the unit does not let the daemon run other programs. `src/daemon/firewall.rs` keeps the choice of the user in `firewall.json`. The rules are set before the interface opens, and the interface does not open without them. [SECURITY.md](SECURITY.md#firewall-of-the-virtual-interface) has the rules in detail.

### Chat

`src/protocol/chat.rs` reads and writes the messages, and `src/daemon/chat.rs` keeps them. The official service has the history. The daemon loads up to 100 messages at a time when a frontend asks, and keeps them in memory only: up to 1000 messages and 3 MiB per chat, 1024 chats, and 16 MiB together. Leaving a network removes its chat, and turning the VPN off removes them all. A new login loads the messages again, because others can have changed or deleted some meanwhile. A chat of a network that is not in the current list is never shown.

The state that the frontends poll has only the names of the chats, a mark for new messages and a number that changes with the messages. The GUI asks for the messages of the chat that is on the screen, and only after that number changed.

### Peer connections

The daemon connects to every authorized member that is online, without a request from the user. The code is in `daemon/connections.rs` and `orchestration/policy.rs`. It opens at most 8 connections at the same time and keeps at most 64 automatic links. Offers that come from an authorized peer are accepted without a question. For each peer the daemon tries several paths at the same time:

- direct TCP;
- UDP with ENET, on local addresses and on the public address found through UES;
- the TCP relay of the official service. It starts later, so a direct path normally wins.

The first path that completes the authenticated handshake is used. An attempt ends after 45 seconds. After a failure the pauses grow from 1.5 to 24 seconds and then to some minutes. A link that the user disconnected stays closed until the user connects it or turns the VPN off and on.

A peer can need the relay only for a moment, for example when it just started. In the automatic mode, the daemon therefore tries the direct paths again: about 30 seconds after a link over the relay began, then 2 minutes and 10 minutes after the attempt before. Each pause has a random part of up to a half. The relay stays in use until a direct path is authenticated. Each end makes at most three attempts. They count for the peer, not for the link, so relay and direct paths cannot alternate without a limit. The count starts again when a new link over the relay begins after an hour without an attempt, when the user changes the transport, and when the VPN or the authorization of the peer starts anew. A link that stays on the relay gets no more attempts. There is no attempt within 10 minutes after a direct link of this peer broke early. A link does not count as broken when the user chose another transport, or when an attempt of this computer that replaces it is already in the handshake. If the other end replaces a young direct link, this computer still counts it as broken. At most two peers are tried at the same time. If the link over the relay ends during an attempt, the daemon accepts a waiting offer of the peer or starts a normal attempt over all paths, unless a direct path is already in the handshake. A healthy direct link is never replaced by itself.

The user can choose one transport for a peer: automatic, direct TCP, ENET or relay. The choice lasts until the service stops. A working link is replaced only after the new one is authenticated. In a test in December 2026, the official Windows client did not answer to a new connection while one that it had started was alive. The old link then stays, the attempts go on with longer and longer pauses, and the window says so. After the user disconnects and connects again, only the chosen transport is used. With TCP chosen on both ends, two copies of this client cannot connect, because the side that answers does not announce a TCP address.

### Data plane

- Ethernet frames carry IPv4, IPv6 and ARP only. VLAN frames are dropped.
- The source MAC, the IPv4 or IPv6 source and the ARP sender must belong to the peer that sent the frame. Link-local IPv6 addresses do not follow from the address of the peer, so they are dropped.
- In IPv6, only TCP, UDP, ICMPv6 and fragments pass. A neighbor message must name the addresses of its sender. Router messages and redirects are dropped.
- Broadcast and multicast frames from this device go to every connected, authorized peer.
- Frames from one peer are never sent on to another peer.
- The MTU is 1500. There can be 128 links. Each link has a queue of 64 frames. A full queue drops frames and does not grow.

## GUI

The GUI is a separate Cargo workspace. It does not link the root crate. It only knows the socket protocol. The interface is written in Slint (`gui/ui/`). The connection and the messages are in `gui/src/backend/`. `gui/src/session.rs` turns one answer of the daemon into one state, and the windows, the tray, the title, the notifications and the activity list all use that state. `gui/src/rows.rs` prepares the list, `gui/src/chat.rs` the chat, and `gui/src/outcome.rs` explains the result of a command. The GUI has a Full and a Compact mode in the same process. Only one instance runs at a time. Closing the GUI does not turn the VPN off.

## Files

| Path | Content |
|---|---|
| `/etc/rustmin-vpn/config.toml` | optional daemon configuration |
| `/var/lib/rustmin-vpn/identity` | device identity. Keep it private |
| `/var/lib/rustmin-vpn/state.json` | whether the user wants the VPN on |
| `/var/lib/rustmin-vpn/firewall.json` | the firewall mode and the open ports |
| `$XDG_CONFIG_HOME/rustmin-gui/settings.json` | GUI preferences |
| `/run/rustmin-vpn/daemon.sock` | local socket |

See [PROTOCOL.md](PROTOCOL.md) for the messages and [SECURITY.md](SECURITY.md) for the trust boundaries.
