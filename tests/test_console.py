"""Run the documented two-client walkthrough over local TCP sockets."""

import os
from pathlib import Path
import queue
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest


REPO = Path(__file__).resolve().parents[1]


class ConsoleClient:
    def __init__(self, port, keydir):
        self.output = []
        self.lines = queue.Queue()
        self.process = subprocess.Popen(
            [sys.executable, "-B", "-u", str(REPO / "chat.py"),
             "--port", str(port), "--keydir", str(keydir)],
            cwd=REPO,
            env=dict(os.environ, PYTHONUTF8="1"),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, encoding="utf-8", bufsize=1,
        )
        self.reader = threading.Thread(target=self.read_output, daemon=True)
        self.reader.start()

    def read_output(self):
        for line in self.process.stdout:
            self.output.append(line)
            self.lines.put(line)
        self.lines.put(None)

    def send(self, text):
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()

    def expect(self, text):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                line = self.lines.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                break
            if line is None:
                break
            if text in line:
                return line
        raise AssertionError(f"Expected {text!r} in console output\n{''.join(self.output)}")

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
        self.process.wait(timeout=10)
        self.reader.join(timeout=5)
        self.process.stdin.close()
        self.process.stdout.close()


class ConsoleWalkthroughTests(unittest.TestCase):
    def start_client(self, port, keydir):
        client = ConsoleClient(port, keydir)
        self.addCleanup(client.close)
        return client

    def test_plaintext_tamper_encryption_exit_and_identity_reload(self):
        keys = tempfile.TemporaryDirectory()
        self.addCleanup(keys.cleanup)
        with socket.socket() as first, socket.socket() as second:
            first.bind(("127.0.0.1", 0))
            second.bind(("127.0.0.1", 0))
            port_a = first.getsockname()[1]
            port_b = second.getsockname()[1]
        keys_a, keys_b = Path(keys.name) / "alice", Path(keys.name) / "bob"
        alice = self.start_client(port_a, keys_a)
        bob = self.start_client(port_b, keys_b)
        fingerprints = []
        for client in (alice, bob):
            client.expect("Generated NEW RSA-2048 identity key")
            line = client.expect("My fingerprint : ")
            fingerprint = line.split("My fingerprint : ", 1)[1].strip()
            self.assertRegex(fingerprint, r"^[0-9A-F]{4}( [0-9A-F]{4}){15}$")
            fingerprints.append(fingerprint)
            client.expect("Listening on TCP port")
        fp_a, fp_b = fingerprints
        self.assertNotEqual(fp_a, fp_b)
        bob.send("")
        bob.expect("Waiting for the peer to connect")
        alice.send(f"127.0.0.1:{port_b}")
        alice.expect("Connected to 127.0.0.1:")
        bob.expect("Connected to 127.0.0.1:")

        for client, fingerprint in ((alice, fp_a), (bob, fp_b)):
            client.send("/fp")
            client.expect("MY IDENTITY KEY FINGERPRINT")
            client.expect(fingerprint)
        alice.send("plaintext from Alice")
        bob.expect("[peer | PLAINTEXT] plaintext from Alice")
        bob.send("plaintext from Bob")
        alice.expect("[peer | PLAINTEXT] plaintext from Bob")

        alice.send("/sendkey")
        for client, fingerprint in ((alice, fp_b), (bob, fp_a)):
            client.expect("PEER PUBLIC KEY RECEIVED - VERIFY OUT OF BAND")
            client.expect(fingerprint)
        bob.send("/reject")
        bob.expect("Peer key REJECTED and discarded")
        alice.expect("Peer REJECTED your fingerprint")
        alice.send("/sendkey")
        bob.expect("PEER PUBLIC KEY RECEIVED - VERIFY OUT OF BAND")
        bob.expect(fp_a)
        alice.send("/accept")
        alice.expect("Usage: /accept <full SHA-256 fingerprint compared out of band>")
        alice.send("/accept " + fp_b)
        alice.expect("Peer key TRUSTED. Fingerprint: " + fp_b)
        bob.expect("Peer has verified YOUR fingerprint")
        bob.send("/accept " + fp_a.replace(" ", "").lower())
        bob.expect("Peer key TRUSTED. Fingerprint: " + fp_a)
        alice.expect("Peer has verified YOUR fingerprint")

        alice.send("/keyx tamper")
        bob.expect("RSA-PSS signature INVALID")
        bob.expect("No new session key installed")
        alice.expect("Peer rejected the key exchange: RSA-PSS signature INVALID")
        for client in (alice, bob):
            client.send("/status")
            client.expect("OFF (plaintext)")

        alice.send("/keyx")
        check_value = r"SHA256\(K\)\[:8\] = ([a-f0-9]{16})"
        check_a = re.search(check_value, alice.expect("key check value")).group(1)
        for step in range(1, 7):
            bob.expect(f"[OK] {step}.")
        check_b = re.search(check_value, bob.expect("key check value")).group(1)
        bob.expect("[OK] 7. AES-256 session key installed; sent key confirmation")
        alice.expect("Peer proved it holds K")
        alice.expect("AES-256 session established")
        self.assertEqual(check_a, check_b)
        for client in (alice, bob):
            client.send("/status")
            client.expect("AES-256-GCM ON")

        alice.send("encrypted from Alice - ঢাকা")
        bob.expect("[peer | DECRYPTED #1] encrypted from Alice - ঢাকা")
        bob.send("encrypted from Bob")
        alice.expect("[peer | DECRYPTED #1] encrypted from Bob")
        alice.send("second encrypted message")
        bob.expect("[peer | DECRYPTED #2] second encrypted message")
        bob.send("/quit")
        alice.expect("Peer left the chat.")
        alice.send("")
        self.assertEqual(alice.process.wait(timeout=10), 0)
        self.assertEqual(bob.process.wait(timeout=10), 0)

        for keydir, fingerprint in ((keys_a, fp_a), (keys_b, fp_b)):
            client = self.start_client(0, keydir)
            client.expect("Loaded existing RSA-2048 identity key")
            self.assertIn(fingerprint, client.expect("My fingerprint : "))


if __name__ == "__main__":
    unittest.main()
