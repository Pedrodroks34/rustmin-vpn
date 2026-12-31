Rustmin VPN is an unofficial, native Linux client that is compatible with Radmin VPN. It has a service, a command line and a window. It is not made, endorsed or supported by Famatech.

## New in @VERSION@

- **Firewall for the VPN**, for IPv4 and IPv6, with three modes: Protected, Gaming / custom rules, and Unrestricted. It does not change UFW, firewalld or your own rules. It warns you when UFW is active and has no rule for the VPN.
- **Public networks and requests.** You can search the public networks, and ask to join a private one without its password.
- **Administration.** Accept, remove, mute and promote members, and change the settings and the password of a network.
- **IPv6** between the members.
- **Chat.** Reply, change, delete, block a member and report a message.
- The window starts in English, and there is a README in Portuguese.
- **Security.** Corrections in the check of who is a member of a network. Update from an older version.

An installed version keeps its device, networks and settings in the update. **After an update, open Settings and choose a mode of the firewall.** Until then the members of your networks can reach your computer as before. A new installation starts with Protected. If the window was open during the update, close it and open it again.

## Read this first

- **No independent person has audited this program.** The cryptography and the login to the official service had a source review with AI assistance only. A review by a qualified person is still open. The protocol also has [known weaknesses](https://github.com/Pedrodroks34/rustmin-vpn/blob/@TAG@/docs/SECURITY.md#known-limits) that this client cannot remove.
- **No run of several hours was made with these programs.** A run of five hours was planned and not made. Slow growth of memory, or failures that need hours, are not excluded.
- The number @VERSION@ is not a promise of security or of long-term stability.
- The files are not signed. `SHA256SUMS` finds a damaged download. It does not prove who made the file.

## Files

| System | File |
|---|---|
| Arch Linux, CachyOS | `rustmin-vpn-@FULL@-x86_64.pkg.tar.zst` |
| Debian 12 and 13, Ubuntu 24.04 and 26.04 | `rustmin-vpn_@FULL@_amd64.deb` |
| Fedora 44 and 45 | `rustmin-vpn-@FULL@.fc44.x86_64.rpm` |
| Other systems with systemd | `rustmin-vpn-@FULL@-linux-x86_64.tar.gz` |
| Debian and Ubuntu on arm64 | `rustmin-vpn_@FULL@_arm64.deb` |
| Fedora on arm64 | `rustmin-vpn-@FULL@.fc44.aarch64.rpm` |
| Other systems with systemd on arm64 | `rustmin-vpn-@FULL@-linux-aarch64.tar.gz` |
| Source of the packages | `rustmin-vpn-@VERSION@.tar.gz` |

Most computers have an x86_64 processor. Check the download first:

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

## Install

| System | Command |
|---|---|
| Arch Linux, CachyOS | `sudo pacman -U ./rustmin-vpn-@FULL@-x86_64.pkg.tar.zst` |
| Debian, Ubuntu | `sudo apt install ./rustmin-vpn_@FULL@_amd64.deb` |
| Fedora | `sudo dnf install ./rustmin-vpn-@FULL@.fc44.x86_64.rpm` |
| Portable archive | `tar -xzf rustmin-vpn-@FULL@-linux-x86_64.tar.gz`, then `sudo ./install.sh` in its directory |

On arm64, use the name of the file from the table above.

Then give your user access, log out and in again, and start the service:

```sh
sudo usermod -aG rustmin-vpn "$USER"
sudo systemctl start rustmin-vpn.service
```

Open **Rustmin VPN** from the menu. No package starts the service at boot. If you want that, use `sudo systemctl enable rustmin-vpn.service`.

The window starts in English. To change it, open **Settings** and then **Interface language**.

## Remove

| System | Command |
|---|---|
| Arch Linux, CachyOS | `sudo pacman -R rustmin-vpn` |
| Debian, Ubuntu | `sudo apt remove rustmin-vpn` |
| Fedora | `sudo dnf remove rustmin-vpn` |
| Portable archive | `sudo /usr/local/share/rustmin-vpn/uninstall.sh` |

Your device identity and your settings stay. [Installation](https://github.com/Pedrodroks34/rustmin-vpn/blob/@TAG@/docs/INSTALLATION.md#delete-all-data) says how to delete them too.

## What works

- Login, join and leave, and more than one network at the same time.
- Direct connections over TCP and over UDP with ENET, and connections through the official relay.
- IPv4 and IPv6, the firewall of the VPN, the administration of networks, and the chat.
- Tray icon, themes, Portuguese and English.

[Validation](https://github.com/Pedrodroks34/rustmin-vpn/blob/@TAG@/docs/VALIDATION.md) says what was tested with the official service and the official Windows client, with which package, and what was not. Most of the new functions were tested with the official Windows client, with development builds of the source of @VERSION@. The long transfers and the recovery after failures were tested with 0.1.0-35 only.

## Known limitations

- Tested with one version of the official Windows client, 2.1.4952.2.
- There is no kill switch, no remote control with Radmin Viewer and Server, no proxy and no automatic update.
- UFW and firewalld also filter the VPN. If one is active, the settings show the command that lets the VPN through.
- The report of a chat message was tested with a simulated service only.
- A connection that ends without a message, for example when a cable is pulled out, is noticed after about 65 seconds.
- In the automatic mode, a connection over the relay needs at least 30 seconds to change to a direct one. After a young direct connection broke, the next direct attempt waits 10 minutes.
- A connection that the Windows client started keeps its transport.
- ENET at full speed can lose single packets for a moment. In one run, one of 600 UDP messages over the relay got no answer.
- Some commands of `rustmin` end with code 0 after an error, for example `join`, `leave`, `list` and `connect`. Scripts must not rely on the code.
- Some Rust crates of the window have no maintainer today, and two versions were withdrawn by their authors.
- Games and other programs are mostly untested.

## Licence

GPL-3.0-only. `NOTICE` has the MIT notice of an earlier version of this project. Every package has the licences of the Rust crates in `THIRD_PARTY_LICENSES.txt`.

Please report a security problem as [SECURITY.md](https://github.com/Pedrodroks34/rustmin-vpn/blob/@TAG@/SECURITY.md) says, not in a public issue.
