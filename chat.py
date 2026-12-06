"""
chat.py - CSE722 Project 1: peer-to-peer encrypted console chat over TCP.

Run on two machines:    python chat.py
One user types the other machine's IP address, the other just presses Enter.
Type /help inside the chat for the list of commands.
"""

import argparse
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import time

import crypto_utils as cu

DEFAULT_PORT = 5000
MAX_FRAME = 1024 * 1024          # 1 MiB safety limit per frame
MAX_CLOCK_SKEW = 120             # seconds a key-exchange message stays valid
KEYX_NONCE_BYTES = 16

HELP = """
Commands
  /help            show this help
  /fp              show MY identity-key fingerprint (read it aloud to your peer)
  /peerfp          show the peer's verified fingerprint
  /sendkey         step v  : send my public key (peer replies with theirs)
  /accept <fingerprint>  step v : trust the full SHA-256 fingerprint compared out of band
  /reject          step v  : fingerprint did NOT match -> discard peer key
  /keyx            step vi : generate an AES-256 key and send it securely
  /keyx tamper     demo    : same, but corrupt the message in transit (must FAIL)
  /status          show connection / trust / encryption state
  /quit            leave the chat
Anything else you type is sent as a chat message
(plaintext before /keyx, AES-256-GCM encrypted after confirmation).
While key confirmation is pending, chat sends are blocked; resend after completion.
"""


def b64e(b):
    return base64.b64encode(b).decode()


def b64d(s):
    return base64.b64decode(s)


def short_hex(b, n=24):
    h = b.hex()
    return h if len(h) <= n else h[:n] + "..."


class ChatPeer:
    def __init__(self, key_dir, listen_port):
        self.listen_port = listen_port
        self.private_key, created = cu.load_or_create_identity(key_dir)
        self.public_key = self.private_key.public_key()
        self.my_fp = cu.fingerprint(self.public_key)
        self.key_dir = key_dir
        self.created = created

        self.sock = None
        self.connected = threading.Event()
        self.send_lock = threading.Lock()
        self.print_lock = threading.Lock()
        # Console commands and received frames share this lock. Each handler
        # checks and updates trust/session state atomically with its wire sends.
        self.state_lock = threading.Lock()
        self.running = True

        # step v state
        self.sent_my_key = False
        self.pending_peer_key = None     # received but not yet verified
        self.peer_key = None             # verified (trusted) peer key
        self.peer_fp = None

        # step vi / vii state
        self.pending_keyx = None         # (aes_key, nonce) waiting for KEYCONF
        self.session_key = None
        self.seen_keyx_nonces = set()
        self.send_seq = 0
        self.recv_seq = 0

    # ------------------------------------------------------------------ output
    def out(self, text=""):
        with self.print_lock:
            sys.stdout.write("\r" + text + "\n> ")
            sys.stdout.flush()

    def box(self, title, lines):
        width = max(len(title), *(len(l) for l in lines)) + 4
        rows = ["+" + "-" * (width - 2) + "+",
                "| " + title.ljust(width - 4) + " |",
                "+" + "-" * (width - 2) + "+"]
        rows += ["| " + l.ljust(width - 4) + " |" for l in lines]
        rows.append("+" + "-" * (width - 2) + "+")
        self.out("\n".join(rows))

    # ------------------------------------------------------------- networking
    def start_listener(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", self.listen_port))
        srv.listen(1)
        self.listener = srv

        def accept_loop():
            try:
                conn, addr = srv.accept()
            except OSError:
                return                      # listener closed because we connected out
            if self.connected.is_set():
                conn.close()
                return
            self.sock = conn
            self.peer_addr = addr
            self.connected.set()

        threading.Thread(target=accept_loop, daemon=True).start()

    def connect_to(self, host, port):
        s = socket.create_connection((host, port), timeout=10)
        s.settimeout(None)
        if self.connected.is_set():          # peer connected to us first
            s.close()
            return
        self.sock = s
        self.peer_addr = (host, port)
        self.connected.set()

    def send(self, obj):
        data = json.dumps(obj).encode()
        with self.send_lock:
            self.sock.sendall(struct.pack(">I", len(data)) + data)

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("peer closed the connection")
            buf += chunk
        return buf

    def receive_loop(self):
        try:
            while self.running:
                (length,) = struct.unpack(">I", self._recv_exact(4))
                if length > MAX_FRAME:
                    raise ConnectionError("frame too large")
                msg = json.loads(self._recv_exact(length))
                self.dispatch(msg)
        except (ConnectionError, OSError) as e:
            if self.running:
                self.out(f"*** Disconnected: {e}. Press Enter to exit.")
        except Exception as e:                       # malformed input
            self.out(f"*** Protocol error: {e!r}. Press Enter to exit.")
        self.running = False

    # ---------------------------------------------------------------- dispatch
    def dispatch(self, msg):
        handler = {
            "MSG": self.on_plain_msg,
            "PUBKEY": self.on_pubkey,
            "KEY_VERIFIED": self.on_key_verified,
            "KEY_REJECTED": self.on_key_rejected,
            "KEYX": self.on_keyx,
            "KEYX_FAIL": self.on_keyx_fail,
            "KEYCONF": self.on_keyconf,
            "ENC": self.on_encrypted_msg,
            "BYE": self.on_bye,
        }.get(msg.get("type"))
        if handler is None:
            self.out(f"*** Unknown message type: {msg.get('type')!r}")
        else:
            with self.state_lock:
                handler(msg)

    # ---------------------------------------------------- step iv: plaintext
    # Change 1 - Enforce encrypted-chat state
    # Step iv permits plaintext before key exchange. Step vii uses encrypted
    # chat after confirmation. Previously MSG frames were always displayed and
    # typing during the exchange could send plaintext. Reject plaintext after
    # establishment and block outgoing chat until pending confirmation finishes.
    def on_plain_msg(self, msg):
        if self.session_key is not None:
            self.out("*** Plaintext message rejected: AES-256-GCM is ON.")
            return
        self.out(f"[peer | PLAINTEXT] {msg['text']}")

    # -------------------------------------------- step v: public-key exchange
    # Change 2 - Bind acceptance to the verified fingerprint
    # Step v requires comparing each identity fingerprint out of band. A bare
    # /accept previously trusted whichever key was pending at execution time.
    # Require the compared fingerprint and check/install that key under the
    # shared state lock. A trusted identity is fixed for this connection.
    def cmd_sendkey(self, is_reply=False):
        self.send({"type": "PUBKEY", "reply": is_reply,
                   "pem": cu.public_key_to_pem(self.public_key).decode()})
        self.sent_my_key = True
        self.out("[key] My public identity key was sent to the peer.")

    def on_pubkey(self, msg):
        try:
            key = cu.public_key_from_pem(msg["pem"].encode())
        except Exception as e:
            self.out(f"[key] Received an invalid public key: {e}")
            return
        fingerprint = cu.fingerprint(key)
        if self.peer_key is not None:
            if fingerprint == self.peer_fp:
                self.out("[key] Received public key is already trusted.")
            else:
                self.out("[key] Different peer identity rejected. Start a fresh connection "
                         "to verify a different identity.")
            return
        self.pending_peer_key = key
        self.box("PEER PUBLIC KEY RECEIVED - VERIFY OUT OF BAND", [
            "Fingerprint (SHA-256) of the key just received:",
            "  " + fingerprint,
            "",
            "Ask your peer to type /fp and read THEIR fingerprint aloud",
            "(or compare screens). If every group matches, type",
            "/accept followed by the full fingerprint you compared.",
            "Use uppercase or lowercase, with optional spaces.",
            "If fingerprints differ, type /reject (possible man-in-the-middle!).",
        ])
        if not msg.get("reply") and not self.sent_my_key:
            self.cmd_sendkey(is_reply=True)

    def cmd_accept(self, fingerprint=""):
        expected = "".join(fingerprint.split()).upper()
        if len(expected) != 64 or any(c not in "0123456789ABCDEF" for c in expected):
            self.out("[key] Usage: /accept <full SHA-256 fingerprint compared out of band>. "
                     "Enter all 64 hex digits; use either case and optional spaces.")
            return
        if self.pending_peer_key is None:
            self.out("[key] No peer key is waiting for verification.")
            return
        pending_fp = cu.fingerprint(self.pending_peer_key)
        if expected != pending_fp.replace(" ", ""):
            self.out("[key] Fingerprint mismatch. Pending key remains untrusted. "
                     "Compare the current fingerprint out of band or use /reject.")
            return
        self.peer_key = self.pending_peer_key
        self.peer_fp = pending_fp
        self.pending_peer_key = None
        self.send({"type": "KEY_VERIFIED"})
        self.out(f"[key] [OK] Peer key TRUSTED. Fingerprint: {self.peer_fp}")

    def cmd_reject(self):
        if self.pending_peer_key is None:
            self.out("[key] No peer key is waiting for verification.")
            return
        self.pending_peer_key = None
        self.send({"type": "KEY_REJECTED"})
        self.out("[key] [X] Peer key REJECTED and discarded.")

    def on_key_verified(self, msg):
        self.out("[key] [OK] Peer has verified YOUR fingerprint out of band.")

    def on_key_rejected(self, msg):
        self.out("[key] [X] Peer REJECTED your fingerprint - keys do not match!")

    # ------------------------------------------- step vi: AES key agreement
    def cmd_keyx(self, tamper=False):
        if self.pending_keyx is not None:
            self.out("[keyx] Key confirmation is pending. Wait before starting another exchange.")
            return
        if self.peer_key is None:
            self.out("[keyx] Exchange and verify public keys first "
                     "(/sendkey, /accept <fingerprint>).")
            return
        aes_key = cu.new_aes_key()
        nonce = os.urandom(KEYX_NONCE_BYTES)
        ts = int(time.time())
        enc_key = cu.rsa_encrypt(self.peer_key, aes_key)
        signed = cu.keyx_signed_data(self.my_fp, self.peer_fp, nonce, ts, enc_key)
        signature = cu.sign(self.private_key, signed)

        lines = [
            "1. Generated fresh AES-256 session key K (32 random bytes)",
            f"   key check value  SHA256(K)[:8] = {hashlib.sha256(aes_key).hexdigest()[:16]}",
            "2. C = RSA-OAEP-SHA256(peer_public_key, K)      -> confidentiality",
            f"   C = {short_hex(enc_key)}",
            "3. N = 16-byte random nonce, T = current timestamp -> freshness",
            f"   N = {nonce.hex()}   T = {ts}",
            "4. S = RSA-PSS-SHA256(my_private_key,",
            "        'CSE722-KEYX-v1'|myFP|peerFP|N|T|C)       -> authenticity+integrity",
            f"   S = {short_hex(signature)}",
            "5. Sending KEYX(C, N, T, S) and waiting for key confirmation...",
        ]
        if tamper:
            enc_key = bytes([enc_key[0] ^ 0x01]) + enc_key[1:]
            lines.append("!! TAMPER DEMO: one bit of C flipped AFTER signing (simulated MITM)")
        self.box("KEY EXCHANGE - INITIATOR", lines)

        self.pending_keyx = (aes_key, nonce)
        self.send({"type": "KEYX", "sender_fp": self.my_fp, "receiver_fp": self.peer_fp,
                   "nonce": b64e(nonce), "ts": ts,
                   "enc_key": b64e(enc_key), "sig": b64e(signature)})

    def on_keyx(self, msg):
        steps = []

        def fail(reason):
            steps.append(f"[X] FAILED: {reason}")
            steps.append("Key REJECTED. No new session key installed.")
            steps.append("Encryption: " + self.encryption_status())
            self.box("KEY EXCHANGE - VERIFICATION (RESPONDER)", steps)
            self.send({"type": "KEYX_FAIL", "reason": reason})

        # 1. sender identity must be a key we verified out of band
        if self.peer_key is None:
            return fail("sender's public key has not been verified (/accept) yet")
        if msg["sender_fp"] != self.peer_fp:
            return fail("sender fingerprint does not match the verified peer key")
        steps.append("[OK] 1. Sender key is the fingerprint-verified peer key")
        steps.append(f"        {self.peer_fp}")

        # 2. message is addressed to me
        if msg["receiver_fp"] != self.my_fp:
            return fail("message was not addressed to my identity key")
        steps.append("[OK] 2. Message is addressed to MY identity key")

        nonce, ts = b64d(msg["nonce"]), int(msg["ts"])
        enc_key, sig = b64d(msg["enc_key"]), b64d(msg["sig"])

        # 3. signature -> authenticity + integrity
        signed = cu.keyx_signed_data(msg["sender_fp"], msg["receiver_fp"], nonce, ts, enc_key)
        try:
            cu.verify(self.peer_key, sig, signed)
        except cu.InvalidSignature:
            return fail("RSA-PSS signature INVALID - message forged or modified")
        steps.append("[OK] 3. RSA-PSS signature valid  -> AUTHENTICITY + INTEGRITY")

        # 4. freshness
        skew = abs(time.time() - ts)
        if skew > MAX_CLOCK_SKEW:
            return fail(f"timestamp too old/new ({int(skew)} s) - possible replay")
        steps.append(f"[OK] 4. Timestamp fresh (skew {int(skew)} s <= {MAX_CLOCK_SKEW} s)")

        # 5. replay
        if nonce in self.seen_keyx_nonces:
            return fail("nonce already used - REPLAY detected")
        self.seen_keyx_nonces.add(nonce)
        steps.append("[OK] 5. Nonce never seen before -> not a replay")

        # 6. decrypt -> confidentiality
        try:
            aes_key = cu.rsa_decrypt(self.private_key, enc_key)
        except ValueError:
            return fail("RSA-OAEP decryption failed")
        if len(aes_key) != cu.AES_KEY_BYTES:
            return fail("decrypted key is not 256 bits")
        steps.append("[OK] 6. RSA-OAEP decrypted with MY private key -> CONFIDENTIALITY")
        steps.append(f"        key check value SHA256(K)[:8] = "
                     f"{hashlib.sha256(aes_key).hexdigest()[:16]}")

        # install key and prove possession of it
        self.session_key = aes_key
        self.send_seq = self.recv_seq = 0
        conf_nonce, conf_ct = cu.aes_encrypt(aes_key, b"KEYCONF|" + nonce, b"KEYCONF")
        self.send({"type": "KEYCONF", "nonce": b64e(conf_nonce), "ct": b64e(conf_ct)})
        steps.append("[OK] 7. AES-256 session key installed; sent key confirmation")
        steps.append("All messages from now on are AES-256-GCM encrypted.")
        self.box("KEY EXCHANGE - VERIFICATION (RESPONDER)", steps)

    def on_keyx_fail(self, msg):
        if self.pending_keyx is None:
            self.out("[keyx] Unexpected key-exchange failure ignored.")
            return
        self.pending_keyx = None
        self.out(f"[keyx] [X] Peer rejected the key exchange: {msg.get('reason')}\n"
                 f"[keyx] Encryption: {self.encryption_status()}")

    def on_keyconf(self, msg):
        if self.pending_keyx is None:
            self.out("[keyx] Unexpected key confirmation ignored.")
            return
        aes_key, nonce = self.pending_keyx
        # Keep the pending marker until validation completes. The state lock
        # prevents the console from sending during validation/key installation.
        try:
            pt = cu.aes_decrypt(aes_key, b64d(msg["nonce"]), b64d(msg["ct"]), b"KEYCONF")
        except (cu.InvalidTag, ValueError, TypeError, KeyError):
            self.pending_keyx = None
            self.out("[keyx] [X] Key confirmation failed (bad tag or malformed message). "
                     "New key NOT installed.\n"
                     f"[keyx] Encryption: {self.encryption_status()}")
            return
        if pt != b"KEYCONF|" + nonce:
            self.pending_keyx = None
            self.out("[keyx] [X] Key confirmation has the wrong nonce. New key NOT installed.\n"
                     f"[keyx] Encryption: {self.encryption_status()}")
            return
        self.session_key = aes_key
        self.send_seq = self.recv_seq = 0
        self.pending_keyx = None
        self.out("[keyx] [OK] Peer proved it holds K (AES-GCM confirmation of nonce N).\n"
                 "[keyx] [OK] AES-256 session established - chat is now ENCRYPTED.")

    # ------------------------------------------ step vii: encrypted messages
    def _msg_aad(self, sender_fp, seq):
        return b"MSG|" + sender_fp.encode() + b"|" + struct.pack(">Q", seq)

    def send_text(self, text):
        if self.pending_keyx is not None:
            self.out("[chat] Message not sent: key confirmation is pending. "
                     "Resend your message after the exchange completes.")
            return
        if self.session_key is None:
            self.send({"type": "MSG", "text": text})
            self.out(f"[me  | PLAINTEXT] {text}")
            return
        self.send_seq += 1
        nonce, ct = cu.aes_encrypt(self.session_key, text.encode(),
                                   self._msg_aad(self.my_fp, self.send_seq))
        self.send({"type": "ENC", "seq": self.send_seq,
                   "nonce": b64e(nonce), "ct": b64e(ct)})
        self.out(f"[me  | ENCRYPTED #{self.send_seq}] {text}\n"
                 f"      on the wire: {short_hex(ct, 48)}")

    def on_encrypted_msg(self, msg):
        if self.session_key is None:
            self.out("*** Encrypted message received but no session key - dropped.")
            return
        seq = int(msg["seq"])
        if seq <= self.recv_seq:
            self.out(f"*** Replayed/out-of-order message #{seq} dropped.")
            return
        try:
            pt = cu.aes_decrypt(self.session_key, b64d(msg["nonce"]), b64d(msg["ct"]),
                                self._msg_aad(self.peer_fp, seq))
        except cu.InvalidTag:
            self.out(f"*** Message #{seq} FAILED integrity check (GCM tag) - dropped.")
            return
        self.recv_seq = seq
        self.out(f"[peer | DECRYPTED #{seq}] {pt.decode(errors='replace')}")

    def on_bye(self, msg):
        self.running = False
        self.out("*** Peer left the chat. Press Enter to exit.")

    # ---------------------------------------------------------------- status
    def encryption_status(self):
        status = "AES-256-GCM ON" if self.session_key else "OFF (plaintext)"
        if self.pending_keyx is not None:
            status += "; key confirmation pending, chat sends blocked"
        return status

    def cmd_status(self):
        self.box("STATUS", [
            f"Connected to   : {self.peer_addr[0]}:{self.peer_addr[1]}",
            f"My fingerprint : {self.my_fp}",
            f"Peer key       : {'TRUSTED ' + self.peer_fp if self.peer_key else 'not verified'}",
            f"Encryption     : {self.encryption_status()}",
        ])

    # ------------------------------------------------------------ main loop
    def handle_line(self, line):
        with self.state_lock:
            self._handle_line(line)

    def _handle_line(self, line):
        cmd = line.strip()
        if not cmd:
            return
        if cmd == "/help":
            self.out(HELP)
        elif cmd == "/fp":
            self.box("MY IDENTITY KEY FINGERPRINT (SHA-256)", [self.my_fp])
        elif cmd == "/peerfp":
            self.out(f"[key] Peer fingerprint: {self.peer_fp or 'not verified yet'}")
        elif cmd == "/sendkey":
            self.cmd_sendkey()
        elif cmd.split(maxsplit=1)[0] == "/accept":
            self.cmd_accept(cmd[len("/accept"):].strip())
        elif cmd == "/reject":
            self.cmd_reject()
        elif cmd == "/keyx":
            self.cmd_keyx()
        elif cmd == "/keyx tamper":
            self.cmd_keyx(tamper=True)
        elif cmd == "/status":
            self.cmd_status()
        elif cmd == "/quit":
            try:
                self.send({"type": "BYE"})
            except OSError:
                pass
            self.running = False
        elif cmd.startswith("/"):
            self.out("Unknown command. Type /help.")
        else:
            self.send_text(line)


def local_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))           # no packet is sent; picks the LAN interface
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    return sorted(ip for ip in ips if not ip.startswith("127."))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="CSE722 encrypted peer-to-peer chat")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT,
                    help=f"TCP port to listen on (default {DEFAULT_PORT})")
    ap.add_argument("--keydir", default=os.path.join(here, "keys"),
                    help="folder for the identity key pair (default ./keys)")
    args = ap.parse_args()

    peer = ChatPeer(args.keydir, args.port)
    print("=" * 66)
    print(" CSE722 Encrypted Chat")
    print("=" * 66)
    print(("Generated NEW" if peer.created else "Loaded existing") +
          f" RSA-2048 identity key from {os.path.abspath(args.keydir)}")
    print(f"My fingerprint : {peer.my_fp}")
    print(f"My IP address  : {', '.join(local_ips()) or 'unknown'}")
    print(f"Listening on TCP port {args.port}")
    print("-" * 66)

    peer.start_listener()
    while not peer.connected.is_set():
        target = input("Peer IP to connect to (ip or ip:port), "
                       "or press Enter to wait for the peer: ").strip()
        if not target:
            print("Waiting for the peer to connect...")
            peer.connected.wait()
            break
        host, _, port = target.partition(":")
        try:
            peer.connect_to(host, int(port) if port else DEFAULT_PORT)
        except (OSError, ValueError) as e:
            print(f"Could not connect to {target}: {e}")
    try:
        peer.listener.close()
    except OSError:
        pass

    print(f"Connected to {peer.peer_addr[0]}:{peer.peer_addr[1]}. Type /help for commands.")
    receiver = threading.Thread(target=peer.receive_loop, daemon=True)
    receiver.start()

    sys.stdout.write("> ")
    sys.stdout.flush()
    while peer.running:
        try:
            line = input()
        except (EOFError, KeyboardInterrupt):
            line = "/quit"
        if not peer.running:
            break
        try:
            peer.handle_line(line)
        except OSError as e:
            print(f"*** Send failed: {e}")
            break
    # Finish the socket before closing it so Windows delivers the queued BYE
    # and the receiving thread exits before the process tears down its output.
    peer.running = False
    try:
        peer.sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    receiver.join(timeout=2)
    try:
        peer.sock.close()
    except OSError:
        pass
    print("Bye.")


if __name__ == "__main__":
    main()
