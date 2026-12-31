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
| A peer in one of your networks | is authenticated, but may send wrong or hostile data. In a public network it can be anybody |
| A device that only asked to join a network | has no access and gets no connection until an administrator accepts it |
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
| Peer to local network stack | only IPv4, IPv6 and ARP frames with the addresses of that peer |
| Peer to the programs of this computer | the firewall of the virtual interface, see below |

`CAP_NET_ADMIN` is a strong right. A compromised daemon could change the network configuration of the computer.

The unit allows the socket family `AF_NETLINK`. The daemon needs it to set its firewall rules, because it may not run programs such as `nft`. The capabilities did not change for that.

## Firewall of the virtual interface

- The daemon has one table of nftables, for IPv4 and IPv6 together. Its rules name the virtual interface. Other interfaces are not affected.
- The table has an owner. The kernel removes it when the daemon ends, and other programs cannot change it.
- The rules are in force before the interface opens. If they cannot be set, the interface stays closed. A change replaces all rules in one step. If it fails, the old rules stay.
- In the modes Protected and Custom, new connections from members are dropped, except ping, neighbor discovery and the ports of the list. The same rules hold for traffic from the VPN that this computer would pass on, for example to a container with a published port. Traffic towards the VPN is not filtered.
- A member can answer to a port of this computer that sent a broadcast or multicast message, until 3 seconds after the last such message. In that time a member can also send other UDP data to that port. The ports of services that the system itself sends from do not open this way: 137, 138, 1900, 3702, 5353 and 5355.
- The development commands `start --data-dir … --peer` and `join-session … --peer` open the interface without these rules. The service does not use them.
- The rules of UFW, firewalld and other firewalls are never read for a decision and never changed. Both sides have to allow a connection. The daemon only looks whether an active UFW has a rule for the interface, and warns the user when it does not. It asks the kernel for that, and runs no program.
- A new installation is Protected. An installation from before 1.2.0 filters nothing until the user chooses. The window reminds the user.
- A choice that cannot be read from the disk counts as Protected. The damaged file is kept.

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
3. A peer cannot use the address of another peer. This covers IPv4, IPv6, ARP and neighbor discovery. Router messages and redirects of IPv6 are dropped.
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
14. A device that waits for the approval of an administrator is not a member.
15. The virtual interface is not open without the firewall rules that the user chose.

## Secrets

| Secret | Storage |
|---|---|
| Network password | memory of the daemon only. It is forgotten at power off or restart |
| Device identity | file with mode 0600 in a directory with mode 0700 |
| Session keys | memory only |
| Chat messages | memory of the daemon and of the window only. The official service keeps the history |
| On or off, and the firewall mode | `state.json` and `firewall.json` in the same directory. They hold no secret |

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
- **Services on your computer.** With the mode Unrestricted, members of your networks can reach every program that listens on the virtual address. With open ports they reach those ports, whatever program uses them.
- **Public networks.** Everybody can join them. The official service does not check who the members are.
- **Group membership.** It is checked when a program connects. Someone removed from the group keeps an open connection until it closes.
- **Relay.** Relay traffic passes through a server of the official service. It is encrypted between the peers, but the secret for that comes from the same service. Do not rely on it against the operator of the service.
- **Chat.** The messages go through the official service, which stores them and can read them. The peers do not encrypt them for each other. Every user in the group `rustmin-vpn` can read the chats of this device through the socket. A message given to `rustmin chat send` is visible to other local users while the command runs.
- **Interruption.** Someone on the network path can break a connection.

## Checks

Unit and integration tests cover access, revocation, stale offers and wrong input. Fuzz targets cover the parsers. The packages were tested in containers and virtual machines. [VALIDATION.md](VALIDATION.md) has the results and their limits.
