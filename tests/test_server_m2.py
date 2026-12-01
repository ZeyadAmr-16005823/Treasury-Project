"""Member 2, Milestone 2: server-side threshold opening of the vault.

Founder setup, the member share/proof code and the server are the real ones, all
inside a temporary directory.
"""
import io
import json
import logging
import socket
import tempfile
import threading
import unittest
from contextlib import closing
from itertools import combinations
from pathlib import Path
from unittest import mock

from treasury import founder, member
from treasury.group import G, P
from treasury.handshake import client_handshake
from treasury.opening import load_public_vault
from treasury.server import (OPEN_OP, RequestRejected, ServerPaths, TreasuryServer,
                             VaultOpening, init_identity, load_identity)
from treasury.sharing import hex_element


def quiet_logger(name, stream=None):
    log = logging.getLogger(f"test-m2-{name}")
    log.handlers[:] = [logging.StreamHandler(stream) if stream else logging.NullHandler()]
    log.setLevel(logging.INFO)
    log.propagate = False
    return log


def patch_data_dir(case, root: Path) -> None:
    """Point the founder and member modules at a temporary data directory."""
    patches = [mock.patch.object(member, "DATA_DIR", root)]
    for name, value in (("DATA_DIR", root), ("FOUNDER_DIR", root / "founder"),
                        ("FOUNDER_PRIVATE", root / "founder" / "founder_private.pem"),
                        ("FOUNDER_PUBLIC", root / "founder.pub"), ("VAULT_DIR", root / "vault"),
                        ("GENERATIONS_DIR", root / "vault" / "generations"),
                        ("CURRENT_FILE", root / "vault" / "current.json"),
                        ("REQUESTS_DIR", root / "requests"), ("CERTS_DIR", root / "certs")):
        patches.append(mock.patch.object(founder, name, value))
    for p in patches:
        p.start()
        case.addCleanup(p.stop)


class VaultTestCase(unittest.TestCase):
    weak: set = set()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        patch_data_dir(self, self.root)
        self.paths = ServerPaths(self.root)
        init_identity(self.paths, quiet_logger("init"))
        for name in member.MEMBER_NAMES:
            member.init_identity(name, quiet_logger("init"))
        founder.setup_ca(mock.Mock())
        founder.sign_certificates(mock.Mock())
        founder.setup_vault(mock.Mock())
        self.identity = load_identity(self.paths)
        self.server_output = io.StringIO()
        self.log = quiet_logger("server", self.server_output)

    def body(self, name):
        return member.build_open_share_body(member.load_identity(name))

    def corrupted_body(self, name, with_proof=True):
        """A5: the share d_i * g, with the honest (now wrong) proof or none."""
        body = self.body(name)
        body["d"] = hex_element(int(body["d"], 16) * G % P)
        if not with_proof:
            del body["proof"]
        return body


class OpeningHandlerTests(VaultTestCase):
    """The ``open-share`` handler on its own (requests already authenticated)."""

    def setUp(self):
        super().setUp()
        self.opening = VaultOpening(self.identity.founder_public_key, self.root, self.weak)

    def submit(self, name, body=None):
        return self.opening.handle(name, {"op": OPEN_OP, "body": body or self.body(name)}, self.log)

    def assertRejected(self, name, body, fragment):
        before = self.opening.pending
        with self.assertRaises(RequestRejected) as caught:
            self.submit(name, body)
        self.assertIn(fragment, str(caught.exception))
        self.assertEqual(self.opening.pending, before)  # nothing was counted

    def test_every_three_of_five_opens_the_vault(self):
        bodies = {name: self.body(name) for name in member.MEMBER_NAMES}
        for subset in combinations(member.MEMBER_NAMES, 3):
            with self.subTest(subset=subset):
                self.opening.last_opened = None
                replies = [self.submit(name, bodies[name]) for name in subset]
                self.assertEqual([r["status"] for r in replies],
                                 ["waiting (1/3)", "waiting (2/3)", "opened"])
                used = [int(name[1:]) for name in subset]
                self.assertEqual(replies[-1]["used"], used)
                self.assertEqual(self.opening.last_opened, (used, founder.VAULT_PLAINTEXT))

    def test_two_members_cannot_open(self):
        self.submit("M1")
        self.assertEqual(self.submit("M2")["status"], "waiting (2/3)")
        self.assertEqual(self.opening.pending, [1, 2])
        self.assertIsNone(self.opening.last_opened)

    def test_repeating_a_share_does_not_count_twice(self):
        self.submit("M1")
        self.submit("M2")
        self.assertEqual(self.submit("M2")["status"], "waiting (2/3)")
        self.assertIsNone(self.opening.last_opened)

    def test_corrupted_share_is_rejected_and_three_honest_members_still_open(self):
        self.submit("M1")
        self.assertRejected("M3", self.corrupted_body("M3"), "invalid decryption proof")
        self.assertIn("INVALID", self.server_output.getvalue())
        self.submit("M2")
        reply = self.submit("M4")
        self.assertEqual((reply["status"], reply["used"]), ("opened", [1, 2, 4]))
        self.assertEqual(self.opening.last_opened[1], founder.VAULT_PLAINTEXT)

    def test_missing_or_null_proof_is_rejected(self):
        self.assertRejected("M3", self.corrupted_body("M3", with_proof=False), "missing")
        honest = self.body("M3")
        honest["proof"] = None
        self.assertRejected("M3", honest, "missing")

    def test_tampered_or_malformed_proof_is_rejected(self):
        body = self.body("M2")
        body["proof"]["z"] = hex_element(int(body["proof"]["z"], 16) ^ 1)
        self.assertRejected("M2", body, "invalid decryption proof")
        for bad in ({"T1": "00"}, "proof", {**self.body("M2")["proof"], "z": "xyz"}):
            body["proof"] = bad
            self.assertRejected("M2", body, "malformed")

    def test_another_members_share_is_rejected(self):
        self.assertRejected("M2", self.body("M3"), "certified member")
        relabelled = dict(self.body("M3"), index=2)  # right index, proof made for M3
        self.assertRejected("M2", relabelled, "invalid decryption proof")
        self.assertRejected("M1", dict(self.body("M1"), index=True), "certified member")

    def test_wrong_ciphertext_generation_fields_or_d_are_rejected(self):
        good = self.body("M1")
        cases = [
            (dict(good, generation="generation-999"), "generation"),
            (dict(good, c1=hex_element(G)), "c1 mismatch"),
            (dict(good, extra=1), "body must be"),
            ({k: v for k, v in good.items() if k != "d"}, "body must be"),
            (dict(good, d=hex_element(P - 1)), "valid group element"),
            (dict(good, d="ff"), "malformed"),
        ]
        for body, fragment in cases:
            with self.subTest(fragment=fragment):
                self.assertRejected("M1", body, fragment)

    def test_missing_or_modified_vault_is_reported(self):
        body = self.body("M1")
        current = json.loads(founder.CURRENT_FILE.read_text())["generation"]
        frame = founder.GENERATIONS_DIR / current / "public" / "vault.enc"
        frame.write_bytes(frame.read_bytes()[:-1] + b"\x00\x01")
        self.assertRejected("M1", body, "vault is not available")
        founder.CURRENT_FILE.unlink()
        self.assertRejected("M1", body, "vault is not available")

    def test_new_generation_discards_pending_shares(self):
        old = self.body("M3")
        self.submit("M1")
        self.submit("M2")
        founder.setup_vault(mock.Mock(), force=True)
        with self.assertRaises(RequestRejected):
            self.submit("M3", old)  # share made for the previous generation
        self.assertEqual(self.opening.pending, [])
        self.assertEqual(self.submit("M3")["status"], "waiting (1/3)")

    def test_logs_never_contain_a_share_or_the_vault_key_input(self):
        secrets_on_disk = [json.loads(p.read_text())["s_i"]
                           for p in self.root.glob("M*/m2/generations/*/share.json")]
        self.assertEqual(len(secrets_on_disk), 5)
        for name in ("M1", "M2", "M3"):
            self.submit(name)
        output = self.server_output.getvalue()
        self.assertIn("vault OPENED", output)
        for secret in secrets_on_disk:
            self.assertNotIn(secret[:8], output)

    def test_concurrent_submissions_open_exactly_once(self):
        bodies = {name: self.body(name) for name in ("M1", "M2", "M3")}
        replies = []
        threads = [threading.Thread(target=lambda n=n: replies.append(self.submit(n, bodies[n])))
                   for n in bodies]
        for t in threads:
            t.start()
        for t in threads:
            t.join(20)
        self.assertEqual(sorted(r["status"] for r in replies),
                         ["opened", "waiting (1/3)", "waiting (2/3)"])


class WeakNoProofTests(VaultTestCase):
    """A5, server side: ``--weak no-proof``."""

    weak = {"no-proof"}

    def setUp(self):
        super().setUp()
        self.opening = VaultOpening(self.identity.founder_public_key, self.root, self.weak)

    def submit(self, name, body=None):
        return self.opening.handle(name, {"op": OPEN_OP, "body": body or self.body(name)}, self.log)

    def test_corrupted_share_without_proof_spoils_the_opening(self):
        self.submit("M3", self.corrupted_body("M3", with_proof=False))
        self.submit("M1")
        reply = self.submit("M2")
        self.assertEqual((reply["status"], reply["used"]), ("failed", [1, 2, 3]))
        self.assertIsNone(self.opening.last_opened)
        output = self.server_output.getvalue()
        self.assertIn("WEAK no-proof", output)
        self.assertIn("vault opening FAILED", output)

    def test_bad_proof_is_ignored_and_the_next_round_starts_clean(self):
        bad = self.corrupted_body("M3")
        bad["proof"] = "not even a proof"
        self.submit("M3", bad)
        self.submit("M1")
        self.assertEqual(self.submit("M2")["status"], "failed")
        self.assertEqual(self.opening.pending, [])
        for name in ("M1", "M2"):
            self.submit(name)
        self.assertEqual(self.submit("M4")["status"], "opened")

    def test_binding_checks_stay_enabled(self):
        with self.assertRaises(RequestRejected):
            self.submit("M2", self.body("M3"))


class OpeningOverTheNetworkTests(VaultTestCase):
    """Real server and real member client: channel, login and signed requests."""

    def start(self, weak=frozenset()):
        server = TreasuryServer(self.identity, self.paths, self.log, weak=set(weak), port=0)
        server.start_background()
        self.addCleanup(server.stop)
        return server

    def send(self, server, name, body=None):
        identity = member.load_identity(name)
        body = body or member.build_open_share_body(identity)
        with closing(socket.create_connection(("127.0.0.1", server.port), timeout=20)) as sock:
            sock.settimeout(20)
            return member.run_session(sock, identity, quiet_logger("member"),
                                      handshake=client_handshake, requests=[(OPEN_OP, body)])[0]

    def test_three_member_sessions_open_the_vault(self):
        server = self.start()
        replies = [self.send(server, name) for name in ("M5", "M2", "M4")]
        self.assertEqual([r["status"] for r in replies],
                         ["waiting (1/3)", "waiting (2/3)", "opened"])
        self.assertEqual(server.vault_opening.last_opened, ([2, 4, 5], founder.VAULT_PLAINTEXT))

    def test_secure_server_refuses_the_cheating_member_then_opens(self):
        server = self.start()
        self.send(server, "M1")
        with self.assertRaises(member.MemberError) as caught:
            self.send(server, "M3", self.corrupted_body("M3", with_proof=False))
        self.assertIn("missing decryption proof", str(caught.exception))
        self.send(server, "M2")
        self.assertEqual(self.send(server, "M4")["status"], "opened")

    def test_weak_server_flag_reaches_the_opening(self):
        server = self.start({"no-proof"})
        self.send(server, "M3", self.corrupted_body("M3", with_proof=False))
        self.send(server, "M1")
        self.assertEqual(self.send(server, "M2")["status"], "failed")


class CustomThresholdTests(VaultTestCase):
    """The examiner may change t/n: the server must follow the signed vault, not 3/5."""

    def setUp(self):
        # Reuse VaultTestCase with a 2-of-4 vault published before the server is built.
        super().setUp()
        founder.setup_vault(mock.Mock(), t=2, n=4, force=True)
        self.opening = VaultOpening(self.identity.founder_public_key, self.root)

    def submit(self, name, body=None):
        body = body if body is not None else member.build_open_share_body(member.load_identity(name))
        return self.opening.handle(name, {"op": OPEN_OP, "body": body}, self.log)

    def test_two_of_four_opens_with_the_same_plaintext(self):
        vault = load_public_vault(self.identity.founder_public_key, self.root)
        self.assertEqual((vault.t, vault.n), (2, 4))
        self.assertEqual(self.submit("M2")["status"], "waiting (1/2)")
        reply = self.submit("M4")
        self.assertEqual((reply["status"], reply["used"]), ("opened", [2, 4]))
        self.assertEqual(self.opening.last_opened[1], founder.VAULT_PLAINTEXT)

    def test_single_share_cannot_open_a_two_of_four_vault(self):
        self.assertEqual(self.submit("M1")["status"], "waiting (1/2)")
        self.assertEqual(self.opening.pending, [1])
        self.assertIsNone(self.opening.last_opened)

    def test_index_beyond_n_has_no_share_to_submit(self):
        forged = member.build_open_share_body(member.load_identity("M1"))
        forged["index"] = 5  # M5 is certified but this vault only has n=4 shares
        with self.assertRaises(RequestRejected) as caught:
            self.submit("M5", forged)
        self.assertIn("no share", str(caught.exception))
        self.assertEqual(self.opening.pending, [])


if __name__ == "__main__":
    unittest.main()
