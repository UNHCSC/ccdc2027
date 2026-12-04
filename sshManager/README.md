# SSH Session Manager

A Python terminal interface for viewing and disconnecting incoming OpenSSH connections on the local Linux host. Each row shows the authenticated username and remote IP. Wider terminals also show the local address under **Client**, the server process ID, and the terminal, following the layout in `tui.txt`.

## Run

Use Linux 5.3 or newer, Python 3.9 or newer, and `ss` from iproute2. Run on the SSH server with sufficient privileges to see every user's socket and process metadata.

```sh
sudo python3 ssh_manager.py
```

The interface detects ports from OpenSSH listening sockets. For socket activation or a listener managed by another process, supply the SSH port explicitly. Repeat `--port` for additional ports.

```sh
sudo python3 ssh_manager.py --port 22 --port 2222
```

The interface appears inline in the current terminal and grows or shrinks with the session list and confirmation prompt.

## Controls

- **↑ / ↓** moves the `(x)` selection marker between connections. Other rows display `()`.
- **Enter / d** opens the disconnect confirmation. Press **y** to confirm or **n / Esc** to cancel.
- **r** refreshes immediately. The list also refreshes every two seconds.
- **q** quits.

Disconnecting ends the entire selected SSH connection, including channels and forwards sharing it. If you select the connection carrying your current terminal, confirming ends your own connection.

Visibility depends on access to process and socket metadata in the current Linux namespaces. The tool needs to identify both the OpenSSH session process and an unambiguous TCP connection.
