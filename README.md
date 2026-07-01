# MCPyBot

MCPyBot is a simple and fast Minecraft 1.21.11 bot written in Python using a raw protocol connection.

> [!WARNING]
> This bot will only work on non-premium/offline-mode servers.

## Features
- Joins a Minecraft server and sends a configurable join message
- Responds to chat commands such as position, health, uptime, and more
- Supports an optional operator mode with additional `tptome` command
- Can respawn after death

## How to setup

1. Open "Launch.py" in a text editor.
2. Edit the settings near the top to match your server:
   - `HOST`: server IP or hostname
   - `PORT`: server port
   - `USERNAME`: bot name
   - `PREFIX`: command prefix (default: `!`)
   - `JOIN_MESSAGE`: message shown when the bot joins
   - `HAS_OP`: set to `True` if you want additional operator-only commands
3. Run the bot:

```bash
python3 Launch.py
```

## Alternative: run directly with Python
You can also start the bot directly with the command-line options:

```bash
python3 core.py --host 192.168.1.42 --port 25567 --username MyBot
```

## Available commands
By default, the bot responds to these commands using the configured prefix:

- `!ping`
- `!help`
- `!pos`
- `!health`
- `!time`
- `!uptime`
- `!coinflip`
- `!dice`
- `!8ball`
- `!say`
- `!about`

If `HAS_OP` is set to `True`:

- `!tptome`


## Notes
- Currently the only supported Minecraft version is 1.21.11
- Server auth/login plugins (/login) are not supported yet.
