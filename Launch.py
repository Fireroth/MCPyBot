#!/usr/bin/env python3

import subprocess

# --------------------------------
HOST = "192.168.1.42"
PORT = 25567
PREFIX = "!"
USERNAME = "Fireroth_Bot"
JOIN_MESSAGE = "Hello, I am {username}!"
VERBOSE_LOGGING = False
RESPONSE_COOLDOWN = 1.5
HAS_OP = False
# --------------------------------

cmd = [
    "python3",
    "core.py",
    "--host", HOST,
    "--port", str(PORT),
    "--username", USERNAME,
    "--prefix", PREFIX,
    "--join-message", JOIN_MESSAGE,
    "--response-cooldown", str(RESPONSE_COOLDOWN)
]

if VERBOSE_LOGGING:
    cmd.append("--verbose")
if HAS_OP:
    cmd.append("--has_op")

subprocess.run(cmd)