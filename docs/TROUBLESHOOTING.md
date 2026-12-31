# Troubleshooting

Start with these commands. They change nothing:

```sh
systemctl status rustmin-vpn.service
rustmin status
sudo journalctl -u rustmin-vpn.service -n 100
```

## The GUI cannot reach the daemon

1. Look at the service: `systemctl status rustmin-vpn.service`. Start it if it is stopped.
2. Check the group of this session: `id -nG` must list `rustmin-vpn`. If it does not, run `id -nG "$USER"`, which reads the account database instead.
   - Neither lists it: follow [INSTALLATION.md](INSTALLATION.md#first-start).
   - Only the one with the name lists it: your user is in the group, but this session started before and keeps the groups it had then. Log out and in again, or restart the computer. Running `usermod` once more changes nothing.
3. Look at the daemon socket path in Settings, under Advanced. The normal path is `/run/rustmin-vpn/daemon.sock`. The variable `RUSTMIN_SOCKET` also changes it.

If the GUI says that another process answers on the socket, it sent nothing to that process. Look for a wrong `RUSTMIN_SOCKET` or a second daemon.

## The service does not start

After five failures in 60 seconds, systemd stops trying. Read the log, correct the cause, then run:

```sh
sudo systemctl reset-failed rustmin-vpn.service
sudo systemctl start rustmin-vpn.service
```

Common causes:

| Sign | Action |
|---|---|
| Error in the configuration | the file needs every field. Move `/etc/rustmin-vpn/config.toml` away or generate a new one |
| A refusal by SELinux. Look with `sudo ausearch -m avc -ts recent` | none was seen on Fedora 44 and 45. Report it |
| A file that is not a socket at the socket path, or `RUNTIME_DIRECTORY` with SELinux | systemd clears `/run/rustmin-vpn` and starts the service again by itself |
| `/dev/net/tun` is missing | load the module: `sudo modprobe tun` |
| `GLIBC_… not found` | the package was built on a newer system. Build it on yours. See [INSTALLATION.md](INSTALLATION.md#build-a-package) |
| Permission error when the program starts | the libraries are not in `/usr/lib`, `/usr/lib64`, `/lib` or `/lib64`. Add the directory to `ExecPaths` with `sudo systemctl edit rustmin-vpn.service` |

## The window does not open

Run `rustmin-gui` in a terminal and read the message.

- A missing library: install the packages in [INSTALLATION.md](INSTALLATION.md#requirements).
- No graphics driver: `libEGL` needs Mesa or the driver of your graphics card.
- As root: use your normal user.
- Empty squares instead of text: install a font, for example DejaVu or Noto.

The VPN does not need the window. `rustmin status` shows its state.

## The VPN does not turn on

- Check the internet connection. The daemon needs outgoing TCP to port 17301.
- A firewall or proxy may block that port.
- If the connection stops and does not come back, the same identity may be in use on another device. Turn the VPN off there. Then turn it off and on here. Do not copy the identity file to a second computer.

## The networks are gone

The official service lists your networks after each login. If the VPN is on but the list is empty, the login may not be complete. Wait: the daemon tries again with pauses of up to about 45 seconds, and the GUI shows the last error. If a network is still missing, the service does not list this device in it any more. Join it again with the password.

## A peer does not connect

- Both devices must be online and in the same network.
- A connection attempt can take up to 45 seconds. The daemon tries again by itself.
- If you disconnected the peer yourself, choose **Connect**.
- If you chose a transport for the peer, set it back to **Automatic**.
- If a chosen connection type is not used, disconnect the peer and connect it again. In a test, the official Windows client did not answer to another type while a connection that it had started was alive. If the peer then stays without a connection, choose **Automatic**.
- Try again from the other device.
- If only the relay works, a firewall or NAT blocks the direct path. The relay is slower, but it is a normal result.

## Connected, but a program does not work

1. Use "Measure latency" on the peer. A Windows firewall can refuse the ping while other traffic works.
2. If others cannot reach a game or a server on your computer, look at **Settings**, **Network firewall**. In the mode Protected they cannot. Open the ports there. An active UFW or firewalld has to let the VPN through as well. If UFW has no rule for it, the window and `rustmin status` say so and show the command: `sudo ufw allow in on rustmin0`. See [Network firewall](USER_GUIDE.md#network-firewall).
3. Look for another VPN that uses addresses starting with 26, for example another client for the same service: `ip route | grep '^26'`. If a line names another interface, answers can leave through the wrong one. Turn the other VPN off.
4. Check that the program listens on all addresses or on the virtual address.
5. Use the virtual IPv4 address, or the IPv6 address from the menu of the peer. Other addresses do not work.
6. Automatic discovery on the local network does not work for every program. Use the virtual address of the peer if the program allows it.

## The window disappeared

Look in the tray. Starting the program again shows the window that is already running. If there is no tray, turn off "Close to tray" in Settings.

## Turn everything off

```sh
rustmin disconnect
sudo systemctl stop rustmin-vpn.service
```

Closing the GUI is not enough. The command `rustmin stop` only turns the VPN off. It does not end the service. If you stop the service without turning the VPN off, the VPN comes back with the next start.

## Before you share a log

Logs can contain network names, device names, device numbers and addresses. Remove them. Never share:

- network passwords;
- the file `/var/lib/rustmin-vpn/identity`;
- a `.env` file;
- a capture of network traffic.

Do not run the daemon as root and do not disable the protections of the service to solve a problem.

Where to ask: [SUPPORT.md](../SUPPORT.md).
