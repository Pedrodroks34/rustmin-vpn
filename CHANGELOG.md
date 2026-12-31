# Changelog

This file lists the changes that matter to users.

## 1.2.0

### Added

- A firewall for the VPN, for IPv4 and IPv6, in **Settings** and with `rustmin firewall`. **Protected**: the members of your networks cannot open connections to your computer. **Gaming / custom rules**: only the ports that you choose are open. **Unrestricted**: no filter. It covers only the interface of the VPN and does not change UFW, firewalld or your own rules. A new installation is protected. An existing one keeps its behaviour until you choose, and the window reminds you.
- A warning in the window and in `rustmin status` when UFW is active and has no rule for the VPN, with the command that adds it.
- IPv6 between the members, with the addresses of the official client. A member can use only its own address.
- Search of the public networks of the official service, and joining one.
- Joining a network without the password: an administrator accepts or refuses the request.
- Administration of a network: accept, refuse, remove, mute, promote and demote members, accept requests without the password, close the network, and change its password. Also with `rustmin network`.
- A network can be turned off for this device only, without leaving it.
- Chat: reply to a message, change and delete your own messages, delete messages of others as administrator, block a member, and report a message. The report was tested with a simulated service only.
- The menu of a member opens its shared folders and copies its IPv6 address.
- The chat can be used completely with the keyboard.
- A README in Portuguese.

Most of this was tested with the official Windows client. [Validation](docs/VALIDATION.md#120) says what was and what was not.

### Changed

- The window starts in English. An installation with a saved language keeps it.
- Close the window and open it again after the update. The window of 1.1.0 cannot show some of the new notices in a chat.
- The service may use netlink sockets, which set the firewall rules. Its capabilities are the same.

### Security

- **Update from 1.1.0 or older.** They counted a device as a member of a network when it had only asked to join, so this program could accept a connection from it before an administrator approved it. Now both devices must be approved members, and neither may have turned the network off.

## 1.1.0

### Added

- The chat of each network and private chats with one member, as in the official client: a **Chat** page in the GUI, **Send a message** in the menu of a member, **Open chat** in the menu of a network, and `rustmin chat`. The official service keeps the messages, so the ones from before are there too. It was tested between two devices with this client, not with the official Windows client.
- Packages for arm64: DEB, RPM and the portable archive. The tests also run on arm64 computers of GitHub, and the DEB was used in an emulator. Nobody has used them on a real desktop yet.

### Changed

- Ctrl+2 opens the chat. Activity is Ctrl+3 and Settings is Ctrl+4.
- The Arch package needs `libgcc` and no longer all of `gcc-libs`.

### Security

- Newer versions of `zbus` and `zvariant` in the GUI. A strange message on the desktop bus could cut the window off from the bus, use up its memory or end it (RUSTSEC-2026-0724, RUSTSEC-2026-0740 and RUSTSEC-2026-0741).

## 1.0.1

### Added

- The name of this device can be changed, in the GUI (**Settings**, **This device**, **Change name**) and with `rustmin rename NAME`. The official service keeps the name and tells the other members at once. `rustmin status` shows the current name.

### Fixed

- A new name of another member appears at once. Before, it appeared only after the next login.
- The GUI and `rustmin` reported "your user has no access to the VPN service" and asked again for `sudo usermod -aG rustmin-vpn "$USER"` even when the user was already in the group. A session keeps the groups it had when it started, so a user who was added while logged in has no access until the next login. Both now read the account database and tell a member to log out and in again instead.

### Changed

- Newer versions of the libraries for random numbers, sockets, checksums, errors and settings, and of others. This version was not tested with the official Windows client. The tests with it were made before 1.0.0.

## 1.0.0

The first public version. The packages 0.1.0-1 to 0.1.0-37 were for development and were never published. The list says what changed between them, for those who used one.

### Before you use it

- **No independent person has audited this program.** The cryptography and the login to the official service had a source review with AI assistance only. A review by a qualified person is still open.
- No run of several hours was made with these programs, so slow growth of memory or failures that need hours are not excluded.
- The packages are not signed.
- Only x86_64 and one version of the official Windows client were tested. The [known limitations](README.md#known-limitations) and the [test results](docs/VALIDATION.md) say more.

### Added

- Native Linux daemon with login, join and leave of networks, and more than one network at the same time.
- Direct connections over TCP and over UDP with ENET, and connections through the official relay.
- Graphical interface with Full and Compact mode, tray icon, themes, and Portuguese and English texts.
- Command line for basic control.
- Choice of the transport for each peer, in the GUI and with `rustmin peer`.
- Packages for Arch Linux, Debian, Ubuntu and Fedora, and a portable archive with an install and an uninstall script for other systems with systemd. The service is restricted.
- `rustmin --version` and `rustmin-gui --version`.
- Icons in fixed sizes, and the licences of the third-party code in every package.
- The file `NOTICE` with the MIT notice of an earlier version of this project, in the source and in every package.
- User, developer and security documentation.

### Changed

- The daemon restores the VPN after a restart if it was on, logs in without the GUI, and connects to the members of your networks by itself.
- A connection over the relay tries the direct paths again a few times and changes to one that works.
- Two computers with Rustmin VPN can connect to each other through the official relay. Before, only a connection to the Windows client worked there.
- A connection that drops is tried again without a fixed number of attempts, with longer and longer pauses.
- The program is now called Rustmin VPN. The commands are `rustmin` and `rustmin-gui`. The package, the service and the group are called `rustmin-vpn`, and the virtual interface is `rustmin0`. The package moves an existing device identity, copies the configuration and keeps the access of the members of the old group.
- The device identity file is now called `identity`. An existing `identidade.txt` is renamed automatically.
- An identity file with an invalid name or virtual address is refused.
- The commands, options, help and texts of `rustmin` are in English. The development commands `registrar`, `conectar` and `entrar` are now `register`, `attach` and `join-session`, with the options `--data-dir`, `--name`, `--initiate` and `--enet-only`. The old names do not work.
- The answers, errors and logs of the service are in English. The Portuguese interface shows them in Portuguese, and the English interface no longer shows Portuguese errors. For programs that read the socket: the list of connections calls the direct type `tcp`, not `direto`.
- The CLI asks for the network password. `--password` still works, but it prints a warning.
- The window was redesigned. It says for every member if there is a connection and which kind, and shows a number only when it was measured. All functions work with the keyboard. The themes differ in layout, not only in colour. It follows the fonts, the light or dark mode and the "less motion" setting of the desktop.
- Deleting a network for all members needs a separate switch in the window. A power off in the window also wins while the VPN signs in again.
- `rustmin` prints the line with its version only when it starts the service, and ends with an error if you have no access to the service.
- The removal of the Arch package also turns off the start at boot.

### Security

- The socket of the service has mode 0660. Before, every user could open it, and the service then refused users outside the group `rustmin-vpn`. After you add a user to the group, that user must log out and in again.
- An error in the configuration file names the line and no longer writes its content, which can be a password, to the log.
- The debug output of commands and of the login and network messages hides passwords and keys. An error in the identity file no longer quotes its content.
- Fragments of an ENet message that was overtaken are freed at once. Before, they stayed in memory until the connection ended.
- Access that no login confirmed for one hour ends. Unused cryptographic code was removed.
- Stricter checks for local access, peer identity, revocation, and the size of messages and queues.
- The cryptography and the login to the official service had a source review with AI assistance only. No human cryptographer has reviewed them.
