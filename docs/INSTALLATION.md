# Installation

Take the package from the [release page](https://github.com/Pedrodroks34/rustmin-vpn/releases) if there is one, or build it from the source. Then install it with the package manager of your distribution. All formats have the same files.

A release has the file `SHA256SUMS`. Put it in the directory of the package that you downloaded and check the package:

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

This finds a damaged download. It does not prove who made the file. If a release also has `SHA256SUMS.asc`, its notes say which key signed it and how to check that.

## Supported systems

The processor must be x86_64 or arm64 (aarch64). Nobody has used the arm64 packages on a real desktop yet: the tests ran on computers of GitHub, and the DEB in an emulator. There is no Arch package for arm64. The system needs systemd and the module `tun` of the kernel.

| System | Package | Status |
|---|---|---|
| Arch Linux, CachyOS | Arch package | tested on Arch Linux in a virtual machine and on CachyOS |
| Debian 12 and 13 | DEB | tested in virtual machines |
| Ubuntu 24.04 and 26.04 | DEB | tested in virtual machines |
| Fedora 44 and 45 | RPM | tested in virtual machines, with SELinux on |
| Other distributions with systemd | portable archive | tested on Debian 13 only |
| Gentoo with systemd | portable archive | not tested. There is no ebuild |
| Systems without systemd | none | not supported |

[Validation](VALIDATION.md#distributions) says what was tested on each system. Desktops are listed [below](#desktops).

## Requirements

The package manager installs the libraries. For the portable archive, these must be present:

- glibc 2.35 or newer, OpenSSL 3 (`libssl.so.3`) and fontconfig, with the command `fc-match`;
- for the window: libEGL and libGL with a graphics driver or Mesa, libxkbcommon, libxkbcommon-x11, the Wayland client libraries, libX11, libX11-xcb, libxcb, libXcursor, libXrender and libXi, and libwayland-egl;
- at least one font. `notify-send` is optional and shows notifications.

The computer needs an outgoing connection over TCP to port 17301. Connections between members use other ports.

## Build a package

You need `git` and Rust 1.95 or newer. If your distribution has an older Rust, use [rustup](https://rustup.rs). The build downloads the Rust crates. In a clone of the repository, on the distribution that will use the package:

| Format | Build tools | Command | Result in `target/dist` |
|---|---|---|---|
| Arch | `base-devel`, `python`, and the packages in `packaging/arch/PKGBUILD` | `packaging/build.sh arch` | `rustmin-vpn-<version>-x86_64.pkg.tar.zst` |
| DEB | `build-essential debhelper pkg-config libssl-dev libfontconfig-dev python3` | `packaging/build.sh deb` | `rustmin-vpn_<version>_amd64.deb` or `_arm64.deb` |
| RPM | `rpm-build systemd-rpm-macros gcc cargo openssl-devel fontconfig-devel desktop-file-utils python3` | `packaging/build.sh rpm` | `rustmin-vpn-<version>.x86_64.rpm` or `.aarch64.rpm` |
| Portable archive | the same as for DEB, without `debhelper` | `packaging/build.sh archive` | `rustmin-vpn-<version>-linux-x86_64.tar.gz` or `-linux-aarch64.tar.gz` |

The build does not install these tools. On Arch Linux, this installs all of them:

```sh
sudo pacman -S --needed base-devel glibc gcc-libs openssl-3 zlib brotli zstd fontconfig freetype2 expat bzip2 libpng libxkbcommon libxkbcommon-x11 libglvnd wayland libx11 libxcursor libxi libxrandr dbus hicolor-icon-theme ttf-dejavu cargo python
```

The RPM needs the `cargo` package of Fedora. Rust from rustup is not enough there.

A program works on the distribution that built it and on newer ones. A DEB from Debian 12 also works on Debian 13, Ubuntu 24.04 and Ubuntu 26.04. Build the RPM on Fedora 44, also for Fedora 45: Fedora 45 builds with OpenSSL 4, which was not tested. Do not install a package on a system that is older than the one that built it.

The packages have no signature. If somebody gives you a package, compare its checksum with one that you got in another way:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

## Install

Run these commands in the directory of the package. After a build, that is `target/dist`. If it holds more than one version, write the full file name. On arm64, write `arm64` for `amd64` and `aarch64` for `x86_64`.

Arch Linux, CachyOS:

```sh
sudo pacman -U ./rustmin-vpn-*-x86_64.pkg.tar.zst
```

Debian, Ubuntu:

```sh
sudo apt install ./rustmin-vpn_*_amd64.deb
```

Fedora:

```sh
sudo dnf install ./rustmin-vpn-*.x86_64.rpm
```

Portable archive:

```sh
tar -xzf rustmin-vpn-*-linux-x86_64.tar.gz
cd rustmin-vpn-*-linux-x86_64
sudo ./install.sh
```

`install.sh` checks the files and the libraries before it changes anything. It writes below `/usr/local` only, and it stops if a package of the distribution is installed. Use one kind of installation, not both. If you change from the archive to a package, run the uninstall script of the archive first. Your data stays.

## First start

Every device registers with the same name, `radmin-device`. You can change the name later, in the settings of the window or with `rustmin rename NAME`. To register with your own name from the start, see [Configuration](#configuration).

1. Add your user to the group that may control the VPN, then log out and in again:

   ```sh
   sudo usermod -aG rustmin-vpn "$USER"
   ```

   A member of this group has full control of the VPN. Add only people you trust.

2. Start the service:

   ```sh
   sudo systemctl start rustmin-vpn.service
   ```

   To start it at every boot, use `sudo systemctl enable rustmin-vpn.service`. No package does this for you.

3. Open Rustmin VPN from the application menu, or run `rustmin-gui`. Run it as your normal user, never as root.

The first time, the service starts with the VPN off. Later it restores your last choice. The [user guide](USER_GUIDE.md) explains the next steps.

## What is installed

The portable archive uses `/usr/local` instead of `/usr`.

| Path | Content |
|---|---|
| `/usr/bin/rustmin` | service and command line |
| `/usr/bin/rustmin-gui` | window |
| `/usr/lib/systemd/system/rustmin-vpn.service` | service |
| `/usr/lib/sysusers.d/rustmin-vpn.conf` | system user and group `rustmin-vpn` |
| `/usr/share/applications/rustmin-vpn.desktop` | menu entry |
| `/usr/share/icons/hicolor/*/apps/rustmin-vpn.*` | icons |
| `/usr/share/doc/rustmin-vpn` | documentation |
| `/usr/share/licenses/rustmin-vpn` | licence, and the notices of the third-party code. Debian and Ubuntu have them in the documentation |

These are created when the program runs:

| Path | Content |
|---|---|
| `/var/lib/rustmin-vpn` | device identity and last state. Only the service can read it |
| `/run/rustmin-vpn/daemon.sock` | socket of the service, for root and the group `rustmin-vpn` |
| `~/.config/rustmin-gui` | settings of the window, for each user |

The service runs as the user `rustmin-vpn`, never as root. Its only capability is `CAP_NET_ADMIN`, which it needs for the virtual interface.

## Configuration

A configuration file is optional. The service reads `/etc/rustmin-vpn/config.toml` if it exists. No package creates, changes or replaces it, except the [change from `radmin-vpn-linux`](#change-from-radmin-vpn-linux). The file must contain every field, so start from the default:

```sh
rustmin config --generate config.toml
sudo install -D -m 0640 -g rustmin-vpn config.toml /etc/rustmin-vpn/config.toml
sudo systemctl try-restart rustmin-vpn.service
```

The last command is for a service that runs already. Repeat it after every change.

The service uses these fields:

| Field | Meaning |
|---|---|
| `server.address`, `server.port` | control server |
| `identity.device_id` | name used when the device registers for the first time. The default is the same on every installation |
| `interface.interface_name` | name of the virtual interface. The default is `rustmin0` |
| `interface.mock_mode` | test mode without a real interface |

The other fields are read, but the service does not use them today. Do not put a network password in this file. For more detail in the logs, run `sudo systemctl edit rustmin-vpn.service`, add these lines, and restart the service:

```ini
[Service]
Environment=RUST_LOG=debug
```

`identity.device_id` is the name for the registration, the first time you turn the VPN on. Later it changes nothing. Use `rustmin rename NAME` then.

## Desktops

| Desktop | Status |
|---|---|
| KDE Plasma on Wayland | tested: Plasma 6.8 on Arch Linux. Window, tray icon, taskbar |
| GNOME on Wayland | tested: GNOME 50 on Ubuntu 26.04. Window and dock. No tray icon |
| Xfce on X11 | tested: Xfce 4.20 on Debian 13. Window, tray icon, taskbar |
| Others | not tested |

GNOME has no tray for this kind of icon without an extension. There, turn off **Close to tray** in Settings, or start the program again to show its window.

## Update

Download or build the new package and install it with the same command as the first time. For the portable archive, run `install.sh` of the new version.

A running service restarts, and the VPN is interrupted for a few seconds. It is on again if it was on, and your networks and connections come back. The device identity, the configuration, the settings of the window and the start at boot are kept. If the window was open, close it and open it again to use the new version.

If an installation or an update was interrupted, for example by a loss of power, repair it with the same package. Your data stays:

| System | Command |
|---|---|
| Arch Linux, CachyOS | `sudo pacman -U --overwrite '*rustmin*' ./<file>`. See below for its errors |
| Debian, Ubuntu | `sudo dpkg --configure -a`, then `sudo apt install --reinstall ./<file>` |
| Fedora | `sudo dnf install ./<file>`, then `sudo dnf reinstall ./<file>`. A killed `rpm` can leave temporary files. This deletes them: `sudo find /usr -regextype posix-extended -regex '.*rustmin.*;[0-9a-f]{8}' -delete` |
| Portable archive | `sudo ./install.sh` |

A `pacman` that was killed can leave two things:

- "unable to lock database": check that no other `pacman` runs, then `sudo rm /var/lib/pacman/db.lck`.
- `could not open file …/rustmin-vpn-<version>/desc`: the entry of this package is incomplete. Delete only this entry with `sudo rm -r /var/lib/pacman/local/rustmin-vpn-<version>`.

Then run the command of the table again.

After an update from 0.1.0-10 or older, turn the VPN on once yourself.

## Remove

| System | Command |
|---|---|
| Arch Linux, CachyOS | `sudo pacman -R rustmin-vpn` |
| Debian, Ubuntu | `sudo apt remove rustmin-vpn` |
| Fedora | `sudo dnf remove rustmin-vpn` |
| Portable archive | `sudo /usr/local/share/rustmin-vpn/uninstall.sh` |

This stops the service, removes the virtual interface and its route, and deletes the programs. Your data stays: the device identity in `/var/lib/rustmin-vpn`, `/etc/rustmin-vpn`, the account `rustmin-vpn`, and the settings of the window. A later installation uses them again.

### Delete all data

Without the identity, a later installation registers as a new device with a new address. It is then not a member of your networks. Leave them first, or their members see an old device that stays offline.

- Debian and Ubuntu: `sudo apt purge rustmin-vpn` deletes the identity and the configuration.
- Portable archive: `sudo /usr/local/share/rustmin-vpn/uninstall.sh --purge` also deletes the account. If you removed the program before, that script is gone. Then use `sudo ./uninstall.sh --purge` from the unpacked archive.
- Arch and Fedora, after the removal of the package:

  ```sh
  sudo rm -r /var/lib/rustmin-vpn
  sudo rm -rf /etc/rustmin-vpn
  ```

The account has no files after this. To delete it too, use `sudo userdel rustmin-vpn`, and `sudo groupdel rustmin-vpn` if the group still exists. Each user can delete the settings of the window with `rm -r ~/.config/rustmin-gui`.

## Change from radmin-vpn-linux

This is for the Arch package only. Packages up to 0.1.0-7 were called `radmin-vpn-linux`. When you install `rustmin-vpn`, `pacman` asks to remove the old package. The new package then:

- moves the device identity from `/var/lib/radmin-vpn` to `/var/lib/rustmin-vpn/identity`;
- copies `/etc/radmin-vpn/config.toml`, if it exists, so that only root and the service can read the copy;
- adds the members of the group `radmin-vpn` to the group `rustmin-vpn`.

The virtual interface is now `rustmin0` instead of `radmin0`. Change your own firewall rules and scripts if they use the old name. The old default name `radmin0` in a copied `config.toml` is read as `rustmin0`.

The new service is not started or enabled for you, even if the old one was. The GUI reads your old settings until it saves new ones.

The old user, group and directories stay. When everything works, you can remove them:

```sh
sudo userdel radmin-vpn
sudo groupdel radmin-vpn
sudo rm -r /var/lib/radmin-vpn /etc/radmin-vpn
```

To go back to the old package, first move the identity back to `/var/lib/radmin-vpn/identidade.txt`, with the owner `radmin-vpn` and mode 0600. Otherwise the old version registers a new device with a new address.

## Run from the source tree

See [DEVELOPMENT.md](DEVELOPMENT.md).
