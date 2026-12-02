"""Member 4, Milestone 2: A5 corrupted decryption share (d_3 * g, no proof)."""
import io
import json
import logging
import socket
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from attacks.a5_cheating_member import (corrupt_share_body, honest_body,
                                        run_live_demo, run_secure_demo, run_weak_demo,
                                        setup_world, temporary_data_dir)
from treasury import founder, member
from treasury.group import G, P, is_valid_element
from treasury.handshake import client_handshake
from treasury.server import (OPEN_OP, ServerPaths, TreasuryServer, load_identity)


def quiet_logger(name, stream=None):
    log = logging.getLogger(f"test-a5-{name}")
    log.handlers[:] = [logging.StreamHandler(stream) if stream else logging.NullHandler()]
    log.setLevel(logging.INFO)
    log.propagate = False
    return log


class A5CheatingMemberTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="a5-test-")
        cls.root = Path(cls.tmp.name)
        cls.context = temporary_data_dir(cls.root)
        cls.context.__enter__()
        cls.addClassCleanup(cls.context.__exit__, None, None, None)
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.log = quiet_logger("world")
        cls.world = setup_world(cls.root, cls.log)

    def test_corrupt_share_is_d3_times_g_without_proof(self):
        honest = honest_body("M3")
        original_d = honest["d"]
        forged = corrupt_share_body(honest)

        self.assertEqual(honest["d"], original_d)          # input is unchanged
        self.assertEqual(int(forged["d"], 16), int(original_d, 16) * G % P)
        self.assertTrue(is_valid_element(int(forged["d"], 16)))
        self.assertEqual(forged["index"], 3)
        self.assertEqual(set(forged), {"generation", "c1", "index", "d"})
        self.assertNotIn("proof", forged)
        self.assertIn("proof", honest)

    def test_corrupt_share_rejects_malformed_bodies(self):
        for body in ({}, {"d": 123}, {"d": "not-hex"}):
            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    corrupt_share_body(body)

    def test_secure_server_rejects_cheater_and_honest_members_open(self):
        outcome = run_secure_demo(self.world, self.log)
        self.assertIn("missing decryption proof", outcome.rejected)
        self.assertEqual((outcome.status, outcome.used), ("opened", (1, 2, 4)))
        self.assertTrue(outcome.opened)
        self.assertTrue(outcome.plaintext_ok)

    def test_weak_no_proof_server_accepts_cheater_and_opening_fails(self):
        outcome = run_weak_demo(self.world, self.log)
        self.assertEqual((outcome.status, outcome.used), ("failed", (1, 2, 3)))
        self.assertFalse(outcome.opened)
        self.assertFalse(outcome.plaintext_ok)
        self.assertIn("decryption failed", outcome.detail)

    def test_demo_logs_the_weak_path_but_never_a_share(self):
        stream = io.StringIO()
        log = quiet_logger("capture", stream)
        run_weak_demo(self.world, log)
        output = stream.getvalue()

        self.assertIn("WEAK no-proof", output)
        self.assertIn("FAILED", output)
        share_files = list(self.root.glob("M*/m2/generations/*/share.json"))
        self.assertEqual(len(share_files), 5)
        for path in share_files:
            secret = json.loads(path.read_text(encoding="utf-8"))["s_i"]
            self.assertNotIn(secret[:8], output)

    def test_temporary_data_dir_restores_module_globals(self):
        member_before, founder_before = member.DATA_DIR, founder.DATA_DIR
        with tempfile.TemporaryDirectory(prefix="a5-nested-") as tmp:
            nested = Path(tmp)
            with temporary_data_dir(nested) as root:
                self.assertEqual(root, nested)
                self.assertEqual(member.DATA_DIR, nested)
                self.assertEqual(founder.DATA_DIR, nested)
                self.assertEqual(founder.CURRENT_FILE, nested / "vault" / "current.json")
        self.assertEqual(member.DATA_DIR, member_before)
        self.assertEqual(founder.DATA_DIR, founder_before)


class A5LiveTests(unittest.TestCase):
    """The graded mode: M3 sends the forged share to a real running server."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="a5-live-")
        cls.root = Path(cls.tmp.name)
        cls.context = temporary_data_dir(cls.root)
        cls.context.__enter__()
        cls.addClassCleanup(cls.context.__exit__, None, None, None)
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.log = quiet_logger("live")
        cls.world = setup_world(cls.root, cls.log)
        cls.paths = ServerPaths(cls.root)
        cls.identity = load_identity(cls.paths)

    def start(self, weak=frozenset()):
        server = TreasuryServer(self.identity, self.paths, self.log,
                                weak=set(weak), port=0)
        server.start_background()
        self.addCleanup(server.stop)
        return server

    def honest_send(self, server, name):
        identity = member.load_identity(name)
        body = member.build_open_share_body(identity)
        with closing(socket.create_connection(("127.0.0.1", server.port), timeout=20)) as sock:
            sock.settimeout(20)
            return member.run_session(sock, identity, quiet_logger("member"),
                                      handshake=client_handshake,
                                      requests=[(OPEN_OP, body)])[0]

    def test_live_secure_server_rejects_forged_m3_then_opens(self):
        server = self.start()
        outcome = run_live_demo(self.log, host="127.0.0.1", port=server.port,
                                expect="secure")
        self.assertFalse(outcome.accepted)
        self.assertIn("missing decryption proof", outcome.rejected)

        self.honest_send(server, "M1")
        self.honest_send(server, "M2")
        self.assertEqual(self.honest_send(server, "M4")["status"], "opened")
        self.assertEqual(server.vault_opening.last_opened, ([1, 2, 4], founder.VAULT_PLAINTEXT))

    def test_live_weak_server_accepts_forged_m3_then_opening_fails(self):
        server = self.start({"no-proof"})
        outcome = run_live_demo(self.log, host="127.0.0.1", port=server.port,
                                expect="weak")
        self.assertTrue(outcome.accepted)
        self.assertTrue(outcome.status.startswith("waiting"))
        self.assertEqual(outcome.used, ())

        self.honest_send(server, "M1")
        reply = self.honest_send(server, "M2")
        self.assertEqual((reply["status"], reply["used"]), ("failed", [1, 2, 3]))
        self.assertIsNone(server.vault_opening.last_opened)


if __name__ == "__main__":
    unittest.main()
