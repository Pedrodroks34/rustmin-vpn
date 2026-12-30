# Security model

This document explains what Rustmin VPN protects, what it does not protect, and which rules the code must keep. To report a vulnerability, read the [security policy](../SECURITY.md).

## Status

- The security review of this project was internal. It was not an independent audit.
- **The cryptography and the login to the official service had a source review with AI assistance only. No human cryptographer has reviewed them.** Tests now cover the complete peer handshake in memory, over TCP and over ENET. They do not replace that review.
- There is no certification and no promise that the program has no vulnerabilities.

Do not use Rustmin VPN where a failure of confidentiality would cause serious harm.

## Threat model

| Possible attacker | What the design assumes |
|---|---|
| Someone on the network path | can read, drop, change or send packets. Can always interrupt the connection |
| A peer in one of your networks | is authenticated, but may send wrong or hostile data |
| A former peer | must lose access when the membership ends |
| The official service or someone who controls it | is trusted for identities, memberships and offers. Its messages are still parsed as untrusted data |
| Another user of the computer | must not control the VPN or read its secrets |
| A member of the group `rustmin-vpn` | is trusted to control the VPN |
| root on the computer | is outside the model |

## Privilege boundaries

| Boundary | Control |
|---|---|
| Local program to daemon | the socket has mode 0660 and belongs to the group. The kernel also gives the user id, and the daemon serves only root, the service account and members of the group |
| GUI or CLI to daemon | the client refuses a server that does not run as root, `rustmin-vpn` or the same user |
| Daemon to system | user `rustmin-vpn`, only `CAP_NET_ADMIN`, no programs outside its own file and the library directories, few writable paths, limits for memory and tasks |
| Network to daemon | bounded parsers, queues and times |
| Peer to local network stack | only IPv4 and ARP frames with the address of that peer |

`CAP_NET_ADMIN` is a strong right. A compromised daemon could change the network configuration of the computer.

## Authentication and authorization

These are separate steps:

1. An open transport proves nothing about the other side.
2. The peer handshake must complete with the secret of a current offer from the official service.
3. Authentication alone does not allow traffic. The peer also needs a current shared membership.
4. When the membership ends, the daemon removes the link.

The official service gives the identity, the address and the membership of a peer. The daemon does not accept these values from the peer alone.

## Invariants

A change must not break any of these rules. Each one has regression tests.

1. No data channel exists without a completed peer handshake.
2. No peer sends or receives traffic without current authorization.
3. A peer cannot use the address of another peer.
4. A peer reaches this device only. Its frames are not sent on to other peers.
5. A revocation closes the link and discards queued frames.
6. An old or used offer cannot restore access.
7. Routing uses live, authorized links only.
8. Network data cannot start a privileged operation outside a small fixed set.
9. Local users outside the group cannot control the daemon.
10. Secrets do not appear in normal logs. The service writes no core dumps.
11. Wrong input does not cause a crash or unlimited use of memory.
12. The GUI does not show a peer as authenticated unless the daemon has a live link.
13. A reconnect does not undo a power off by the user.

## Secrets

| Secret | Storage |
|---|---|
| Network password | memory of the daemon only. It is forgotten at power off or restart |
| Device identity | file with mode 0600 in a directory with mode 0700 |
| Session keys | memory only |
| Chat messages | memory of the daemon and of the window only. The official service keeps the history |
| On or off | `state.json` in the same directory. It holds no secret |

Session keys and handshake secrets are wiped after use. Not every copy of a password, of the device credential or of a decrypted message of the service is. A password on the command line (`--password`) is visible to other local users. Use the prompt or `--password-stdin`.

## Known limits

- **Protocol.** The official service sets the algorithms and key sizes. This client cannot make them stronger alone:
  - The integrity check of a record has no key. It finds damage, but it is not authenticated encryption. Someone who can change the traffic and knows its content may be able to forge a record.
  - Both directions of a connection start with the same key and the same first block. Equal beginnings give equal encrypted bytes, and a record is not bound to its direction.
  - The handshake uses SHA-1.
  - The RSA key and the SRP group have 1536 bits, less than the 2048 bits recommended today.
- **Identity of the official service.** It depends on a public key inside the program. There are no certificates.
- **No kill switch.** When the VPN goes down, programs may use another network path.
- **Service not reachable.** Existing links stay authorized for up to one hour without a confirmed login. Then they are closed.
- **Removal that is only left out of a list.** It can take one minute, or 10 minutes if the service sent incomplete lists before. A removal that the service announces is applied at once.
- **Revocation and buffers.** Over TCP and relay, data that the system already accepted can still arrive after a revocation.
- **Services on your computer.** Members of your networks can reach programs that listen on the virtual address. Use a firewall.
- **Group membership.** It is checked when a program connects. Someone removed from the group keeps an open connection until it closes.
- **Relay.** Relay traffic passes through a server of the official service. It is encrypted between the peers, but the secret for that comes from the same service. Do not rely on it against the operator of the service.
- **Chat.** The messages go through the official service, which stores them and can read them. The peers do not encrypt them for each other. Every user in the group `rustmin-vpn` can read the chats of this device through the socket. A message given to `rustmin chat send` is visible to other local users while the command runs.
- **Interruption.** Someone on the network path can break a connection.

## Checks

Unit and integration tests cover access, revocation, stale offers and wrong input. Fuzz targets cover the parsers. The packages were tested in containers and virtual machines. [VALIDATION.md](VALIDATION.md) has the results and their limits.
