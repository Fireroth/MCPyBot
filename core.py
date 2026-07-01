#!/usr/bin/env python3

import argparse
import io
import json
import random
import socket
import struct
import threading
import time
import uuid
import zlib
import traceback
import threading
from datetime import datetime

from protocolConfig import *

# ---------------------------- VarInt / VarLong ----------------------------
def write_varint(value: int) -> bytes:
    result = bytearray()
    value &= 0xFFFFFFFF
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            byte |= 0x80
        result.append(byte)
        if not value:
            break
    return bytes(result)


def read_varint_from_stream(stream) -> int:
    result = 0
    num_read = 0
    while True:
        b = stream.read(1)
        if len(b) == 0:
            raise ConnectionError("Socket closed while reading VarInt")
        byte = b[0]
        result |= (byte & 0x7F) << (7 * num_read)
        num_read += 1
        if not (byte & 0x80):
            break
        if num_read > 5:
            raise ValueError("VarInt too big")
    if result >= (1 << 31):
        result -= (1 << 32)
    return result


def write_string(s: str) -> bytes:
    encoded = s.encode("utf-8")
    return write_varint(len(encoded)) + encoded


def read_string(stream) -> str:
    length = read_varint_from_stream(stream)
    data = stream.read(length)
    if len(data) != length:
        raise ConnectionError("Truncated string")
    return data.decode("utf-8")


def write_uuid(u: uuid.UUID) -> bytes:
    return u.int.to_bytes(16, "big")


def read_uuid(stream) -> uuid.UUID:
    data = stream.read(16)
    if len(data) != 16:
        raise ConnectionError("Truncated UUID")
    return uuid.UUID(int=int.from_bytes(data, "big"))


def read_nbt_from_stream(stream):
    t = stream.read(1)
    if len(t) == 0:
        return None
    tag_type = t[0]
    return read_nbt_tag_from_stream(stream, tag_type)


def read_nbt_tag_from_stream(stream, tag_type):
    if tag_type == 0:  # End
        return None
    elif tag_type == 1:  # Byte
        return struct.unpack("b", stream.read(1))[0]
    elif tag_type == 2:  # Short
        return struct.unpack(">h", stream.read(2))[0]
    elif tag_type == 3:  # Int
        return struct.unpack(">i", stream.read(4))[0]
    elif tag_type == 4:  # Long
        return struct.unpack(">q", stream.read(8))[0]
    elif tag_type == 5:  # Float
        return struct.unpack(">f", stream.read(4))[0]
    elif tag_type == 6:  # Double
        return struct.unpack(">d", stream.read(8))[0]
    elif tag_type == 7:  # Byte Array
        length = struct.unpack(">i", stream.read(4))[0]
        return stream.read(length)
    elif tag_type == 8:  # String
        length = struct.unpack(">H", stream.read(2))[0]
        return stream.read(length).decode("utf-8", errors="replace")
    elif tag_type == 9:  # List
        elem_type = stream.read(1)[0]
        length = struct.unpack(">i", stream.read(4))[0]
        return [read_nbt_tag_from_stream(stream, elem_type) for _ in range(length)]
    elif tag_type == 10:  # Compound
        res = {}
        while True:
            t = stream.read(1)
            if len(t) == 0 or t[0] == 0:
                break
            name_len = struct.unpack(">H", stream.read(2))[0]
            name = stream.read(name_len).decode("utf-8", errors="replace")
            val = read_nbt_tag_from_stream(stream, t[0])
            res[name] = val
        return res
    elif tag_type == 11:  # Int Array
        length = struct.unpack(">i", stream.read(4))[0]
        return [struct.unpack(">i", stream.read(4))[0] for _ in range(length)]
    elif tag_type == 12:  # Long Array
        length = struct.unpack(">i", stream.read(4))[0]
        return [struct.unpack(">q", stream.read(8))[0] for _ in range(length)]
    return None


def extract_text_from_nbt(nbt_obj) -> str:
    if isinstance(nbt_obj, str):
        return nbt_obj
    elif isinstance(nbt_obj, dict):
        text = ""
        if "translate" in nbt_obj:
            translate_key = nbt_obj["translate"]
            with_args = nbt_obj.get("with", [])
            resolved_args = [extract_text_from_nbt(arg) for arg in with_args]
            if resolved_args:
                text = f"{translate_key} [{', '.join(resolved_args)}]"
            else:
                text = translate_key
        elif "text" in nbt_obj:
            text += str(nbt_obj["text"])
        extra = nbt_obj.get("extra")
        if extra:
            text += extract_text_from_nbt(extra)
        # Only process 'with' if we didn't already handle it via 'translate'
        if "translate" not in nbt_obj:
            with_list = nbt_obj.get("with")
            if with_list:
                text += " " + extract_text_from_nbt(with_list)
        return text
    elif isinstance(nbt_obj, list):
        return "".join(extract_text_from_nbt(item) for item in nbt_obj)
    return ""


# ---------------------------- Socket wrapper ----------------------------
class SocketStream:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.compression_threshold = -1  # <0 means compression disabled
        self._lock = threading.Lock()

    def read(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Socket closed")
            buf.extend(chunk)
        return bytes(buf)

    def read_packet(self) -> tuple[int, bytes]:
        packet_length = read_varint_from_stream(self)
        raw = self.read(packet_length)

        if self.compression_threshold >= 0:
            buf = io.BytesIO(raw)
            data_length = read_varint_from_stream(buf)
            remaining = buf.read()
            if data_length == 0:
                decompressed = remaining
            else:
                decompressed = zlib.decompress(remaining)
                if len(decompressed) != data_length:
                    raise ValueError(f"Decompressed size mismatch: {len(decompressed)} != {data_length}")
        else:
            decompressed = raw

        buf = io.BytesIO(decompressed)
        packet_id = read_varint_from_stream(buf)
        payload = buf.read()
        return packet_id, payload

    def send_packet(self, packet_id: int, payload: bytes = b""):
        id_bytes = write_varint(packet_id)
        uncompressed = id_bytes + payload

        if self.compression_threshold >= 0:
            if len(uncompressed) >= self.compression_threshold:
                data_length = write_varint(len(uncompressed))
                compressed = zlib.compress(uncompressed)
                packet_data = data_length + compressed
            else:
                packet_data = write_varint(0) + uncompressed
        else:
            packet_data = uncompressed

        frame = write_varint(len(packet_data)) + packet_data
        with self._lock:
            self.sock.sendall(frame)

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


# ---------------------------- Bot class ----------------------------
class MCPyBot:
    def __init__(self, host: str, port: int, username: str, join_message: str | None = None, prefix: str = "!", verbose: bool = False, response_cooldown: float = 1.5, has_op: bool = False):
        self.verbose = verbose
        self.has_op = has_op
        self.host = host
        self.port = port
        self.username = username
        self.join_message = join_message
        self.prefix = prefix
        self.player_uuid = uuid.uuid3(uuid.NAMESPACE_OID, f"OfflinePlayer:{username}")

        print(type(self.verbose), self.verbose)
        self.stream: SocketStream | None = None
        self.state = STATE_HANDSHAKE
        self.running = False

        self.x = 0.0
        self.y = 0.0
        self.z = 0.0
        self.yaw = 0.0
        self.pitch = 0.0
        self.on_ground = False
        self.entity_id = 0
        self.vel_x = 0.0
        self.vel_y = 0.0
        self.vel_z = 0.0
        self._position_lock = threading.Lock()
        self.health = 20.0
        self.food = 20
        self.start_time = None

        # player tracking (UUID -> username)
        self.players = {}

        self._last_command_time = 0.0
        self.command_cooldown = float(response_cooldown)

    def connect(self):
        print(f"[CONNECT] Connecting to {self.host}:{self.port} ...")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(30)
        sock.connect((self.host, self.port))
        self.stream = SocketStream(sock)
        print("[CONNECT] Connected!")

    def disconnect(self, reason: str = "Bot shutting down"):
        self.running = False
        if self.stream:
            print(f"[DISCONNECT] {reason}")
            self.stream.close()
            self.stream = None

    def do_handshake(self):
        payload = (
            write_varint(PROTOCOL_VERSION) + write_string(self.host) + struct.pack(">H", self.port)
            + write_varint(2)  # next state: Login
        )
        self.stream.send_packet(0x00, payload)
        self.state = STATE_LOGIN
        print(f"[HANDSHAKE] Sent (protocol={PROTOCOL_VERSION})")

    def do_login(self):
        payload = write_string(self.username) + write_uuid(self.player_uuid)
        self.stream.send_packet(LOGIN_SB_LOGIN_START, payload)
        print(f"[LOGIN] Sent Login Start for '{self.username}'")

        while self.state == STATE_LOGIN:
            pkt_id, data = self.stream.read_packet()
            buf = io.BytesIO(data)

            if pkt_id == LOGIN_CB_SET_COMPRESSION:
                threshold = read_varint_from_stream(buf)
                self.stream.compression_threshold = threshold
                print(f"[LOGIN] Compression threshold set to {threshold}")

            elif pkt_id == LOGIN_CB_LOGIN_SUCCESS:
                player_uuid = read_uuid(buf)
                player_name = read_string(buf)
                self.player_uuid = player_uuid
                print(f"[LOGIN] Success! UUID={player_uuid}, Name={player_name}")
                self.stream.send_packet(LOGIN_SB_LOGIN_ACKNOWLEDGED)
                self.state = STATE_CONFIGURATION
                print("[LOGIN] Acknowledged -> Configuration")

            elif pkt_id == LOGIN_CB_DISCONNECT:
                reason = read_string(buf)
                print(f"[LOGIN] Disconnected: {reason}")
                self.disconnect("Kicked during login")
                return

            elif pkt_id == LOGIN_CB_ENCRYPTION_REQUEST:
                print("[LOGIN] Server requires encryption (online-mode)!")
                self.disconnect("Encryption not supported")
                return

            elif pkt_id == LOGIN_CB_LOGIN_PLUGIN_REQUEST:
                msg_id = read_varint_from_stream(buf)
                response = write_varint(msg_id) + b'\x00'  # declined
                self.stream.send_packet(0x02, response)
                print(f"[LOGIN] Plugin request {msg_id} -> declined")

    def _build_client_information(self) -> bytes:
        buf = bytearray()
        buf += write_string("en_us") # locale
        buf += struct.pack("b", 8) # view distance
        buf += write_varint(0) # chat mode (0 = enabled)
        buf += struct.pack("?", True) # chat colors
        buf += struct.pack("B", 0x7F) # displayed skin parts
        buf += write_varint(1) # main hand (1 = right)
        buf += struct.pack("?", False) # enable text filtering
        buf += struct.pack("?", True) # allow server listings
        buf += write_varint(0) # particle status (0 = all)
        return bytes(buf)

    def do_configuration(self):
        self.stream.send_packet(CONFIG_SB_CLIENT_INFORMATION, self._build_client_information())
        print("[CONFIG] Sent Client Information")

        brand_payload = write_string("minecraft:brand") + write_string("MCPyBot")
        self.stream.send_packet(CONFIG_SB_PLUGIN_MESSAGE, brand_payload)
        print("[CONFIG] Sent brand")

        while self.state == STATE_CONFIGURATION:
            pkt_id, data = self.stream.read_packet()
            buf = io.BytesIO(data)

            if pkt_id == CONFIG_CB_FINISH_CONFIGURATION:
                self.stream.send_packet(CONFIG_SB_FINISH_CONFIGURATION)
                self.state = STATE_PLAY
                print("[CONFIG] Finish Configuration -> Play")

            elif pkt_id == CONFIG_CB_KNOWN_PACKS:
                pack_count = read_varint_from_stream(buf)
                packs = []
                for _ in range(pack_count):
                    namespace = read_string(buf)
                    pack_id = read_string(buf)
                    version = read_string(buf)
                    packs.append((namespace, pack_id, version))

                response = write_varint(len(packs))
                for ns, pid, ver in packs:
                    response += write_string(ns)
                    response += write_string(pid)
                    response += write_string(ver)
                self.stream.send_packet(CONFIG_SB_KNOWN_PACKS, response)
                print(f"[CONFIG] Echoed {len(packs)} known packs")

            elif pkt_id == CONFIG_CB_KEEP_ALIVE:
                if len(data) >= 8:
                    self.stream.send_packet(CONFIG_SB_KEEP_ALIVE, data[:8])

            elif pkt_id == CONFIG_CB_PING:
                if len(data) >= 4:
                    self.stream.send_packet(CONFIG_SB_PONG, data[:4])

            elif pkt_id == CONFIG_CB_DISCONNECT:
                try:
                    reason = read_string(buf)
                except Exception:
                    reason = data.hex()
                print(f"[CONFIG] Disconnected: {reason}")
                self.disconnect("Kicked during configuration")
                return

            elif pkt_id == CONFIG_CB_ADD_RESOURCE_PACK:
                rp_buf = io.BytesIO(data)
                rp_uuid = read_uuid(rp_buf)
                response = write_uuid(rp_uuid) + write_varint(3)
                self.stream.send_packet(CONFIG_SB_RESOURCE_PACK_RESPONSE, response)

    def _handle_keep_alive(self, data: bytes):
        if len(data) < 8:
            return
        ka_id = struct.unpack(">q", data[:8])[0]
        self.stream.send_packet(PLAY_SB_KEEP_ALIVE, data[:8])
        if self.verbose:
            print(f"[PLAY] Keep Alive responded (id={ka_id})")

    def send_chat_message(self, message: str):
        if self.state != STATE_PLAY or not self.stream:
            print("[BOT] Cannot send chat message: not in PLAY state")
            return
        print(f"[CHAT] Sending message: {message}")
        try:
            timestamp = int(time.time() * 1000)
            salt = 0
            payload = (
                write_string(message)
                + struct.pack(">q", timestamp)
                + struct.pack(">q", salt)
                + b'\x00' # signature option: False
                + write_varint(0) # offset: 0
                + b'\x00\x00\x00' # acknowledged: 3 empty bytes
                + b'\x00' # checksum: 0 (u8)
            )
            self.stream.send_packet(PLAY_SB_CHAT_MESSAGE, payload)
        except Exception as e:
            print(f"[CHAT] Error sending chat message: {e}")

    def send_chat_command(self, command: str):
        if self.state != STATE_PLAY or not self.stream:
            print("[BOT] Cannot send chat command: not in PLAY state")
            return
        # protocol sends just the command text
        if command.startswith("/"):
            command = command[1:]
        print(f"[CMD] Sending command: /{command}")
        try:
            payload = write_string(command)
            self.stream.send_packet(PLAY_SB_CHAT_COMMAND, payload)
        except Exception as e:
            print(f"[CMD] Error sending chat command: {e}")

    def _handle_synchronize_player_position(self, data: bytes):
        buf = io.BytesIO(data)
        try:
            teleport_id = read_varint_from_stream(buf)
            x = struct.unpack(">d", buf.read(8))[0]
            y = struct.unpack(">d", buf.read(8))[0]
            z = struct.unpack(">d", buf.read(8))[0]
            vel_x = struct.unpack(">d", buf.read(8))[0]
            vel_y = struct.unpack(">d", buf.read(8))[0]
            vel_z = struct.unpack(">d", buf.read(8))[0]
            yaw = struct.unpack(">f", buf.read(4))[0]
            pitch = struct.unpack(">f", buf.read(4))[0]
            flags = struct.unpack(">I", buf.read(4))[0]

            if not (flags & 0x01):
                self.x = x
            else:
                self.x += x
            if not (flags & 0x02):
                self.y = y
            else:
                self.y += y
            if not (flags & 0x04):
                self.z = z
            else:
                self.z += z
            if not (flags & 0x08):
                self.yaw = yaw
            else:
                self.yaw += yaw
            if not (flags & 0x10):
                self.pitch = pitch
            else:
                self.pitch += pitch

            if self.verbose:
                print(f"[PLAY] Position sync: ({self.x:.1f}, {self.y:.1f}, {self.z:.1f}) teleport_id={teleport_id}")

            # confirm teleport
            self.stream.send_packet(PLAY_SB_CONFIRM_TELEPORT, write_varint(teleport_id))

            # send Player Loaded
            self.stream.send_packet(PLAY_SB_PLAYER_LOADED, b"")
            if self.verbose:
                print("[PLAY] Sent Player Loaded packet")

            # apply velocity from server
            with self._position_lock:
                self.vel_x = vel_x
                self.vel_y = vel_y
                self.vel_z = vel_z
                self.on_ground = False

            # Confirm position
            pos_payload = (
                struct.pack(">d", self.x) + struct.pack(">d", self.y) + struct.pack(">d", self.z)
                + struct.pack(">f", self.yaw) + struct.pack(">f", self.pitch)
                + struct.pack(">B", 0x01 if self.on_ground else 0x00)
            )
            self.stream.send_packet(PLAY_SB_SET_PLAYER_POS_AND_ROT, pos_payload)
        except Exception as e:
            print(f"[PLAY] Error parsing position: {e}")

    def _handle_disconnect(self, data: bytes):
        try:
            buf = io.BytesIO(data)
            reason = read_string(buf)
            reason_parsed = json.loads(reason)
            reason = json.dumps(reason_parsed, indent=2)
        except Exception:
            reason = f"(binary) {data[:50].hex()}..."
        print(f"[PLAY] Disconnected by server: {reason}")
        self.disconnect("Kicked by server")

    def _check_for_commands(self, text: str, sender_name: str | None = None):
        # ignore our own messages
        if f"<{self.username}>" in text or f"{self.username}:" in text:
            return

        # command cooldown to prevent spam/kick
        now = time.time()
        if now - self._last_command_time < self.command_cooldown:
            return
        self._last_command_time = now

        # find the command in the message
        words = text.split()
        cmd = None
        cmd_idx = -1
        for i, word in enumerate(words):
            if word.startswith(self.prefix):
                cmd = word.lower()
                cmd_idx = i
                break
        if cmd is None:
            return

        args = words[cmd_idx + 1:] if cmd_idx + 1 < len(words) else []

        if cmd == self.prefix + "ping":
            self.send_chat_message("Pong!")

        elif cmd == self.prefix + "help":
            available_commands = [self.prefix + "ping", self.prefix + "help", self.prefix + "pos", self.prefix + "health", self.prefix + "time", self.prefix + "uptime", self.prefix + "coinflip", self.prefix + "dice", self.prefix + "8ball", self.prefix + "say", self.prefix + "about"]
            op_only_commands = [self.prefix + "tptome"]
            if self.has_op:
                available_commands += op_only_commands
            self.send_chat_message("Commands: " + " ".join(available_commands))

        elif cmd == self.prefix + "tptome" and self.has_op:
            self.send_chat_command("tp " + sender_name)

        elif cmd == self.prefix + "pos":
            with self._position_lock:
                self.send_chat_message(f"Position: X={self.x:.1f} Y={self.y:.1f} Z={self.z:.1f}")

        elif cmd == self.prefix + "health":
            self.send_chat_message(f"Health: {self.health:.1f}/20 | Food: {self.food}/20")

        elif cmd == self.prefix + "time":
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.send_chat_message(f"Server time: {now}")

        elif cmd == self.prefix + "uptime":
            if self.start_time:
                elapsed = time.time() - self.start_time
                hours = int(elapsed // 3600)
                minutes = int((elapsed % 3600) // 60)
                seconds = int(elapsed % 60)
                parts = []
                if hours:
                    parts.append(f"{hours}h")
                if minutes:
                    parts.append(f"{minutes}m")
                parts.append(f"{seconds}s")
                self.send_chat_message(f"Uptime: {' '.join(parts)}")
            else:
                self.send_chat_message("Uptime: just connected!")

        elif cmd == self.prefix + "coinflip":
            result = random.choice(["Heads", "Tails"])
            self.send_chat_message(f"Coin flip: {result}!")

        elif cmd == self.prefix + "dice":
            # Default 1d6 or parse NdM format
            sides = 6
            count = 1
            if args:
                try:
                    if "d" in args[0].lower():
                        parts = args[0].lower().split("d")
                        count = int(parts[0]) if parts[0] else 1
                        sides = int(parts[1]) if parts[1] else 6
                        count = min(count, 15)  # cap at 15 dice
                        sides = max(2, min(sides, 250))  # 2-250 sides
                    else:
                        sides = int(args[0])
                except ValueError:
                    pass
            rolls = [random.randint(1, sides) for _ in range(count)]
            if count == 1:
                self.send_chat_message(f"Rolled a d{sides}: {rolls[0]}")
            else:
                total = sum(rolls)
                self.send_chat_message(f"Rolled {count}d{sides}: {rolls} = {total}")

        elif cmd == self.prefix + "8ball":
            responses = [
                "It is certain.", "Without a doubt.", "Yes, definitely.",
                "You may rely on it.", "Most likely.",
                "Yes.", "Signs point to yes.", "Ask again later.",
                "Better not tell you now.", "Cannot predict now.",
                "Concentrate and ask again.", "Don't count on it.",
                "My reply is no.", "My sources say no.",
                "Very doubtful.",
            ]
            self.send_chat_message(f"8-Ball: {random.choice(responses)}")

        elif cmd == self.prefix + "say":
            if args:
                self.send_chat_message(" ".join(args))
            else:
                self.send_chat_message("Say what?")

        elif cmd == self.prefix + "about":
            self.send_chat_message(
                "MCPyBot v1.0 | MC Protocol 774 (1.21.11) | "
                "A raw-protocol Minecraft bot written in Python"
            )

    def _handle_system_chat(self, data: bytes):
        try:
            buf = io.BytesIO(data)
            content_nbt = read_nbt_from_stream(buf)
            msg = extract_text_from_nbt(content_nbt)
            if msg:
                print(f"[CHAT] {msg}")
                self._check_for_commands(msg)
        except Exception as e:
            print(f"[CHAT] Error parsing system chat: {e}")

    def _handle_player_info_update(self, data: bytes):
        try:
            buf = io.BytesIO(data)
            actions = buf.read(1)[0]
            player_count = read_varint_from_stream(buf)
            for _ in range(player_count):
                player_uuid = read_uuid(buf)
                # add Player
                if actions & 0x01:
                    name = read_string(buf)
                    self.players[player_uuid] = name
                    if self.verbose:
                        print(f"[PLAYERS] Added {name} ({player_uuid})")
                    # Skip properties array
                    prop_count = read_varint_from_stream(buf)
                    for _ in range(prop_count):
                        read_string(buf)  # property name
                        read_string(buf)  # property value
                        has_sig = buf.read(1)[0]
                        if has_sig:
                            read_string(buf)  # signature
                # initialize Chat
                if actions & 0x02:
                    has_data = buf.read(1)[0]
                    if has_data:
                        buf.read(16)  # chat session UUID
                        buf.read(8)   # public key expiry (long)
                        key_len = read_varint_from_stream(buf)
                        buf.read(key_len)  # encoded public key
                        sig_len = read_varint_from_stream(buf)
                        buf.read(sig_len)  # public key signature
                # update Game Mode
                if actions & 0x04:
                    read_varint_from_stream(buf)  # game mode
                # update Listed
                if actions & 0x08:
                    buf.read(1)  # listed (boolean)
                # update Latency
                if actions & 0x10:
                    read_varint_from_stream(buf)  # ping
                # update Display Name
                if actions & 0x20:
                    has_display = buf.read(1)[0]
                    if has_display:
                        read_nbt_from_stream(buf)  # display name (NBT text component)
                # update List Priority
                if actions & 0x40:
                    read_varint_from_stream(buf)  # list priority
                # update Hat
                if actions & 0x80:
                    buf.read(1)  # show hat (boolean)
        except Exception as e:
            if self.verbose:
                print(f"[PLAYERS] Error parsing player info update: {e}")

    def _handle_player_chat(self, data: bytes):
        try:
            buf = io.BytesIO(data)
            global_index = read_varint_from_stream(buf)
            sender_uuid = read_uuid(buf)
            index = read_varint_from_stream(buf)
            
            # signature: option
            has_sig = buf.read(1)
            if len(has_sig) > 0 and has_sig[0] != 0:
                buf.read(256)
                
            plain_message = read_string(buf)
            sender_name = self.players.get(sender_uuid, str(sender_uuid))
            if sender_uuid != self.player_uuid:
                print(f"[CHAT] <{sender_name}> {plain_message}")
                self._check_for_commands(plain_message, sender_name)
        except Exception as e:
            print(f"[CHAT] Error parsing player chat: {e}")

    def _handle_profileless_chat(self, data: bytes):
        try:
            buf = io.BytesIO(data)
            content_nbt = read_nbt_from_stream(buf)
            msg = extract_text_from_nbt(content_nbt)
            if msg:
                print(f"[CHAT-PROFILELESS] {msg}")
                self._check_for_commands(msg)
        except Exception as e:
            print(f"[CHAT-PROFILELESS] Error parsing profileless chat: {e}")

    def _handle_login_play(self, data: bytes):
        try:
            buf = io.BytesIO(data)
            self.entity_id = struct.unpack(">i", buf.read(4))[0]
            print(f"[PLAY] Login (Play): entity_id={self.entity_id}")
        except Exception:
            pass

    def _handle_chunk_batch_finished(self, data: bytes):
        response = struct.pack(">f", 10.0)
        self.stream.send_packet(PLAY_SB_CHUNK_BATCH_RECEIVED, response)

    def _physics_loop(self):
        GRAVITY = -0.08
        DRAG = 0.98
        TICK_RATE = 0.05

        last_time = time.monotonic()

        while self.running and self.state == STATE_PLAY:
            try:
                # Sleep for one tick
                next_time = last_time + TICK_RATE
                sleep_dur = next_time - time.monotonic()
                if sleep_dur > 0:
                    time.sleep(sleep_dur)
                last_time = time.monotonic()

                if not self.running or self.state != STATE_PLAY:
                    break

                with self._position_lock:
                    if not self.on_ground:
                        self.vel_y += GRAVITY
                        self.vel_y *= DRAG
                        self.y += self.vel_y

                    # Send position + rotation to server
                    pos_payload = (
                        struct.pack(">d", self.x)
                        + struct.pack(">d", self.y)
                        + struct.pack(">d", self.z)
                        + struct.pack(">f", self.yaw)
                        + struct.pack(">f", self.pitch)
                        + struct.pack(">B", 0x01 if self.on_ground else 0x00)
                    )
                    self.stream.send_packet(PLAY_SB_SET_PLAYER_POS_AND_ROT, pos_payload)
            except Exception:
                break

    def _handle_combat_death(self, data: bytes):
        buf = io.BytesIO(data)
        try:
            player_id = read_varint_from_stream(buf)
            if player_id == self.entity_id:
                print("[PLAY] Combat Death: Bot died! Sending respawn command...")
                self.stream.send_packet(PLAY_SB_CLIENT_COMMAND, write_varint(0))
        except Exception as e:
            print(f"[PLAY] Error parsing combat death: {e}")

    def _handle_set_health(self, data: bytes):
        if len(data) < 4:
            return
        buf = io.BytesIO(data)
        health = struct.unpack(">f", buf.read(4))[0]
        self.health = health
        try:
            self.food = read_varint_from_stream(buf)
        except Exception:
            pass
        if self.verbose:
            print(f"[PLAY] Bot health updated: {health:.1f}")
        if health <= 0.0:
            print("[PLAY] Health is 0! Sending respawn command...")
            self.stream.send_packet(PLAY_SB_CLIENT_COMMAND, write_varint(0))

    def do_play(self):
        self.running = True
        self._has_position = False
        self.start_time = time.time()

        print("[PLAY] ===========================================")
        print("[PLAY]   Bot is online! Listening for packets…")
        print("[PLAY]   Press Ctrl+C to disconnect.")
        print("[PLAY] ===========================================")

        while self.running:
            try:
                pkt_id, data = self.stream.read_packet()

                if pkt_id == PLAY_CB_KEEP_ALIVE:
                    self._handle_keep_alive(data)

                elif pkt_id == PLAY_CB_SYNCHRONIZE_PLAYER_POSITION:
                    self._handle_synchronize_player_position(data)
                    if not self._has_position:
                        self._has_position = True
                        physics_thread = threading.Thread(target=self._physics_loop, daemon=True)
                        physics_thread.start()
                        if self.join_message:
                            formatted_msg = self.join_message.replace("{username}", self.username)
                            self.send_chat_message(formatted_msg)

                elif pkt_id == PLAY_CB_DISCONNECT:
                    self._handle_disconnect(data)
                    return

                elif pkt_id == PLAY_CB_LOGIN_PLAY:
                    self._handle_login_play(data)
                    self.stream.send_packet(PLAY_SB_CLIENT_INFORMATION, self._build_client_information())
                    print("[PLAY] Sent Client Information")
                    brand_channel = write_string("minecraft:brand")
                    brand_data = write_string("MCPyBot")
                    self.stream.send_packet(PLAY_SB_PLUGIN_MESSAGE, brand_channel + brand_data)
                    print("[PLAY] Sent brand")

                elif pkt_id == PLAY_CB_SYSTEM_CHAT_MESSAGE:
                    self._handle_system_chat(data)

                elif pkt_id == PLAY_CB_PLAYER_CHAT:
                    self._handle_player_chat(data)

                elif pkt_id == PLAY_CB_PROFILELESS_CHAT:
                    self._handle_profileless_chat(data)

                elif pkt_id == PLAY_CB_CHUNK_BATCH_FINISHED:
                    self._handle_chunk_batch_finished(data)

                elif pkt_id == PLAY_CB_PING:
                    if len(data) >= 4:
                        self.stream.send_packet(PLAY_SB_PONG, data[:4])

                #elif pkt_id == PLAY_CB_COMBAT_DEATH:
                #    self._handle_combat_death(data)

                elif pkt_id == PLAY_CB_SET_HEALTH:
                    self._handle_set_health(data)

                elif pkt_id == PLAY_CB_PLAYER_INFO_UPDATE:
                    self._handle_player_info_update(data)

            except ConnectionError as e:
                print(f"[PLAY] Connection lost: {e}")
                self.running = False
                return
            except Exception as e:
                print(f"[PLAY] Error: {e}")
                self.running = False
                return

    def run(self):
        try:
            self.connect()
            self.do_handshake()
            self.do_login()
            if self.state != STATE_CONFIGURATION:
                return
            self.do_configuration()
            if self.state != STATE_PLAY:
                return
            self.do_play()
        except KeyboardInterrupt:
            print("\n[BOT] Interrupted by user.")
        except ConnectionError as e:
            print(f"[BOT] Connection error: {e}")
        except Exception as e:
            print(f"[BOT] Unexpected error: {e}")
            traceback.print_exc()
        finally:
            self.disconnect("Shutting down")


def main():
    parser = argparse.ArgumentParser(description="MCPyBot — Minecraft 1.21.11 bot")
    parser.add_argument("--host", default="localhost", help="Server hostname or IP (default: localhost)")
    parser.add_argument("--port", type=int, default=25565, help="Server port (default: 25565)")
    parser.add_argument("--username", default="MCPyBot", help="Bot username (default: MCPyBot)")
    parser.add_argument("--join-message", default="Hello, I am {username}!", help="Chat message to send on join. Use {username} for bot name. Set to empty string to disable.")
    parser.add_argument("--prefix", default="!", help="Chat prefix for commands (default: !)")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    parser.add_argument("--has_op", action="store_true", help="Enable operator privileges")
    parser.add_argument("--response-cooldown", default="1.5", help="Enable response cooldown (default: 1.5 seconds)")
    args = parser.parse_args()

    bot = MCPyBot(args.host, args.port, args.username, args.join_message, args.prefix, args.verbose, args.response_cooldown, args.has_op)
    bot.run()


if __name__ == "__main__":
    main()
