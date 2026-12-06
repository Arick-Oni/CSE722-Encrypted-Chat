"""Regression tests for encrypted-chat state and fingerprint acceptance."""

import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from chat import ChatPeer, b64d, b64e
import crypto_utils as cu


class ChatSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.keys.cleanup)
        for name in ("alice", "bob", "replacement"):
            cu.load_or_create_identity(Path(cls.keys.name) / name)

    def setUp(self):
        self.alice = self.make_peer("alice")
        self.bob = self.make_peer("bob")
        self.replacement = self.make_peer("replacement")

    def make_peer(self, name):
        peer = ChatPeer(Path(self.keys.name) / name, 5000)
        peer.send = Mock()
        peer.out = Mock()
        peer.peer_addr = ("127.0.0.1", 5001)
        return peer

    def public_frame(self, peer):
        return {"type": "PUBKEY", "reply": True,
                "pem": cu.public_key_to_pem(peer.public_key).decode()}

    def trust(self, receiver, sender):
        receiver.dispatch(self.public_frame(sender))
        receiver.handle_line("/accept " + sender.my_fp)

    def last_frame(self, peer):
        return peer.send.call_args.args[0]

    def output(self, peer):
        return "\n".join(call.args[0] for call in peer.out.call_args_list)

    def establish_session(self):
        self.trust(self.alice, self.bob)
        self.trust(self.bob, self.alice)
        self.alice.handle_line("/keyx")
        self.bob.dispatch(self.last_frame(self.alice))
        self.alice.dispatch(self.last_frame(self.bob))
        self.assertIsNotNone(self.alice.session_key)
        self.assertEqual(self.alice.session_key, self.bob.session_key)

    def confirmation(self, key, exchange_nonce):
        nonce, ct = cu.aes_encrypt(key, b"KEYCONF|" + exchange_nonce, b"KEYCONF")
        return {"type": "KEYCONF", "nonce": b64e(nonce), "ct": b64e(ct)}

    def test_plaintext_before_key_exchange(self):
        self.alice.handle_line("initial plaintext")
        self.assertEqual(self.last_frame(self.alice),
                         {"type": "MSG", "text": "initial plaintext"})
        self.bob.dispatch(self.last_frame(self.alice))
        self.assertIn("[peer | PLAINTEXT] initial plaintext", self.output(self.bob))

    def test_plaintext_rejected_after_establishment(self):
        self.establish_session()
        self.bob.out.reset_mock()
        self.bob.dispatch({"type": "MSG", "text": "untrusted injected text"})
        self.assertIn("Plaintext message rejected", self.output(self.bob))
        self.assertNotIn("untrusted injected text", self.output(self.bob))

    def test_chat_and_repeated_key_exchange_blocked_while_pending(self):
        self.trust(self.alice, self.bob)
        for existing_key in (None, cu.new_aes_key()):
            with self.subTest(encrypted=existing_key is not None):
                self.alice.session_key = existing_key
                self.alice.handle_line("/keyx")
                pending = self.alice.pending_keyx
                self.alice.send.reset_mock()
                self.alice.handle_line("message during exchange")
                self.alice.handle_line("/keyx")
                self.alice.handle_line("/keyx tamper")
                self.alice.handle_line("/status")
                self.alice.send.assert_not_called()
                self.assertIs(self.alice.pending_keyx, pending)
                self.assertIn("Resend your message", self.output(self.alice))
                self.assertIn("key confirmation pending, chat sends blocked", self.output(self.alice))
                self.alice.dispatch({"type": "KEYX_FAIL", "reason": "test rejection"})
                self.assertIsNone(self.alice.pending_keyx)
                self.assertEqual(self.alice.session_key, existing_key)

    def test_tampered_exchange_then_success_and_encrypted_chat_both_ways(self):
        self.trust(self.alice, self.bob)
        self.trust(self.bob, self.alice)
        self.alice.handle_line("/keyx tamper")
        self.bob.dispatch(self.last_frame(self.alice))
        failure = self.last_frame(self.bob)
        self.assertEqual(failure["type"], "KEYX_FAIL")
        self.assertIn("signature INVALID", failure["reason"])
        self.alice.dispatch(failure)
        self.assertIsNone(self.alice.pending_keyx)
        self.assertIsNone(self.alice.session_key)
        self.assertIsNone(self.bob.session_key)
        self.assertIn("Encryption: OFF (plaintext)", self.output(self.alice))
        self.assertIn("Encryption: OFF (plaintext)", self.output(self.bob))

        self.alice.handle_line("/keyx")
        self.bob.dispatch(self.last_frame(self.alice))
        self.alice.dispatch(self.last_frame(self.bob))
        self.assertEqual(self.alice.session_key, self.bob.session_key)
        for sender, receiver in ((self.alice, self.bob), (self.bob, self.alice)):
            sender.handle_line("encrypted reply")
            frame = self.last_frame(sender)
            self.assertEqual(frame["type"], "ENC")
            self.assertNotIn(b"encrypted reply", b64d(frame["ct"]))
            receiver.dispatch(frame)
            self.assertIn("[peer | DECRYPTED #1] encrypted reply", self.output(receiver))

    def test_failed_rekey_preserves_existing_key_and_counters(self):
        self.establish_session()
        self.alice.handle_line("first message")
        self.bob.dispatch(self.last_frame(self.alice))
        original_key = self.alice.session_key
        self.alice.handle_line("/keyx tamper")
        self.bob.dispatch(self.last_frame(self.alice))
        self.alice.dispatch(self.last_frame(self.bob))
        self.assertEqual(self.alice.session_key, original_key)
        self.assertEqual(self.bob.session_key, original_key)
        self.assertEqual(self.alice.send_seq, 1)
        self.assertEqual(self.bob.recv_seq, 1)
        self.assertIn("Encryption: AES-256-GCM ON", self.output(self.alice))
        self.assertIn("Encryption: AES-256-GCM ON", self.output(self.bob))
        self.alice.handle_line("after failed rekey")
        self.bob.dispatch(self.last_frame(self.alice))
        self.assertIn("[peer | DECRYPTED #2] after failed rekey", self.output(self.bob))

    def test_invalid_confirmation_clears_pending_and_reports_resulting_state(self):
        key, exchange_nonce = cu.new_aes_key(), os.urandom(16)
        frames = [
            self.confirmation(cu.new_aes_key(), exchange_nonce),
            self.confirmation(key, os.urandom(16)),
            {"type": "KEYCONF"},
            {"type": "KEYCONF", "nonce": "?", "ct": "?"},
            {"type": "KEYCONF", "nonce": None, "ct": None},
        ]
        for existing_key in (None, cu.new_aes_key()):
            for index, frame in enumerate(frames):
                with self.subTest(encrypted=existing_key is not None, frame=index):
                    self.alice.pending_keyx = (key, exchange_nonce)
                    self.alice.session_key = existing_key
                    self.alice.send_seq = 5
                    self.alice.out.reset_mock()
                    self.alice.dispatch(frame)
                    self.assertIsNone(self.alice.pending_keyx)
                    self.assertEqual(self.alice.session_key, existing_key)
                    self.assertEqual(self.alice.send_seq, 5)
                    self.assertIn("New key NOT installed", self.output(self.alice))
                    self.assertIn("Encryption: " + self.alice.encryption_status(),
                                  self.output(self.alice))

    def test_unsolicited_confirmation_and_failure_leave_session_intact(self):
        self.establish_session()
        existing_key = self.alice.session_key
        self.alice.dispatch({"type": "KEYCONF"})
        self.alice.dispatch({"type": "KEYX_FAIL", "reason": "unsolicited"})
        self.assertEqual(self.alice.session_key, existing_key)
        self.assertIsNone(self.alice.pending_keyx)

    def test_full_fingerprint_formats_are_accepted(self):
        for fingerprint in (self.bob.my_fp, self.bob.my_fp.lower(),
                            self.bob.my_fp.replace(" ", "").lower(),
                            self.bob.my_fp.replace(" ", "\t")):
            with self.subTest(fingerprint=fingerprint):
                alice = self.make_peer("alice")
                alice.dispatch(self.public_frame(self.bob))
                alice.handle_line("/accept\t" + fingerprint)
                self.assertEqual(alice.peer_fp, self.bob.my_fp)
                self.assertEqual(cu.fingerprint(alice.peer_key), self.bob.my_fp)
                self.assertIsNone(alice.pending_peer_key)
                self.assertEqual(self.last_frame(alice), {"type": "KEY_VERIFIED"})

    def test_missing_malformed_and_mismatched_fingerprints_stay_untrusted(self):
        self.alice.dispatch(self.public_frame(self.bob))
        pending = self.alice.pending_peer_key
        for fingerprint in ("", "1234", "G" * 64, "A" * 65, self.replacement.my_fp):
            with self.subTest(fingerprint=fingerprint):
                self.alice.handle_line("/accept " + fingerprint)
                self.assertIsNone(self.alice.peer_key)
                self.assertIsNone(self.alice.peer_fp)
                self.assertIs(self.alice.pending_peer_key, pending)
                self.alice.send.assert_not_called()

    def test_accept_without_pending_key_gives_guidance(self):
        self.alice.handle_line("/accept " + self.bob.my_fp)
        self.assertIn("No peer key is waiting", self.output(self.alice))
        self.alice.send.assert_not_called()

    def test_replacement_before_acceptance_rejects_previously_compared_fingerprint(self):
        self.alice.dispatch(self.public_frame(self.bob))
        self.alice.dispatch(self.public_frame(self.replacement))
        self.alice.handle_line("/accept " + self.bob.my_fp)
        self.assertIsNone(self.alice.peer_key)
        self.assertIn("Fingerprint mismatch", self.output(self.alice))
        self.alice.handle_line("/accept " + self.replacement.my_fp)
        self.assertEqual(self.alice.peer_fp, self.replacement.my_fp)

    def test_rejection_discards_pending_key(self):
        self.alice.dispatch(self.public_frame(self.bob))
        self.alice.handle_line("/reject")
        self.assertIsNone(self.alice.pending_peer_key)
        self.alice.handle_line("/accept " + self.bob.my_fp)
        self.assertIsNone(self.alice.peer_key)
        self.assertEqual(self.last_frame(self.alice), {"type": "KEY_REJECTED"})

    def test_trusted_identity_is_fixed_and_repeated_public_key_is_harmless(self):
        self.establish_session()
        original_key = self.alice.session_key
        self.alice.dispatch(self.public_frame(self.bob))
        self.assertIn("already trusted", self.output(self.alice))
        self.alice.dispatch(self.public_frame(self.replacement))
        self.alice.handle_line("/accept " + self.replacement.my_fp)
        self.assertIn("Start a fresh connection", self.output(self.alice))
        self.assertEqual(self.alice.peer_fp, self.bob.my_fp)
        self.assertEqual(self.alice.session_key, original_key)
        self.assertIsNone(self.alice.pending_peer_key)

    def run_concurrent_actions(self, first_action, second_action, entered, release):
        errors = []
        second_started = threading.Event()
        second_finished = threading.Event()

        def run_first():
            try:
                first_action()
            except BaseException as error:
                errors.append(error)

        def run_second():
            second_started.set()
            try:
                second_action()
            except BaseException as error:
                errors.append(error)
            finally:
                second_finished.set()

        first = threading.Thread(target=run_first, daemon=True)
        second = threading.Thread(target=run_second, daemon=True)
        first.start()
        try:
            self.assertTrue(entered.wait(5), "First action did not reach the validation step")
            second.start()
            self.assertTrue(second_started.wait(5))
            self.assertFalse(second_finished.wait(0.1), "Concurrent action bypassed validation")
        finally:
            release.set()
            first.join(5)
            if second.ident is not None:
                second.join(5)
        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        if errors:
            raise errors[0]

    def test_concurrent_public_key_cannot_replace_key_during_acceptance(self):
        self.alice.dispatch(self.public_frame(self.bob))
        compared_key = self.alice.pending_peer_key
        replacement_frame = self.public_frame(self.replacement)
        entered, release = threading.Event(), threading.Event()
        fingerprint = cu.fingerprint

        def paused_fingerprint(key):
            if key is compared_key:
                entered.set()
                self.assertTrue(release.wait(5))
            return fingerprint(key)

        with patch.object(cu, "fingerprint", side_effect=paused_fingerprint):
            self.run_concurrent_actions(
                lambda: self.alice.handle_line("/accept " + self.bob.my_fp),
                lambda: self.alice.dispatch(replacement_frame), entered, release,
            )
        self.assertEqual(self.alice.peer_fp, self.bob.my_fp)
        self.assertIs(self.alice.peer_key, compared_key)
        self.assertIsNone(self.alice.pending_peer_key)
        self.assertIn("Different peer identity rejected", self.output(self.alice))

    def test_message_waits_for_confirmation_validation_and_uses_installed_key(self):
        self.trust(self.alice, self.bob)
        key, exchange_nonce = cu.new_aes_key(), os.urandom(16)
        self.alice.pending_keyx = (key, exchange_nonce)
        confirmation = self.confirmation(key, exchange_nonce)
        self.alice.send.reset_mock()
        entered, release = threading.Event(), threading.Event()
        decrypt = cu.aes_decrypt

        def paused_decrypt(*args):
            self.assertIsNotNone(self.alice.pending_keyx)
            entered.set()
            self.assertTrue(release.wait(5))
            return decrypt(*args)

        with patch.object(cu, "aes_decrypt", side_effect=paused_decrypt):
            self.run_concurrent_actions(
                lambda: self.alice.dispatch(confirmation),
                lambda: self.alice.handle_line("send after confirmation"), entered, release,
            )
        frame = self.last_frame(self.alice)
        self.assertEqual(frame["type"], "ENC")
        self.assertEqual(frame["seq"], 1)
        self.assertIsNone(self.alice.pending_keyx)
        plaintext = decrypt(key, b64d(frame["nonce"]), b64d(frame["ct"]),
                            self.alice._msg_aad(self.alice.my_fp, 1))
        self.assertEqual(plaintext, b"send after confirmation")


if __name__ == "__main__":
    unittest.main()
