"""Local Creations transport checks, using a disposable executable."""

import asyncio
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bunker_creations import Client, CreationsError


class CreationsClientTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        home = Path(folder.name).resolve()
        env = patch.dict(os.environ, HOME=str(home), BUNKER_CREATIONS_PORT="14310", BUNKER_SENTINEL="hidden")
        env.start()
        self.addCleanup(env.stop)
        self.binary = home / "bunker"
        self.client = Client(str(self.binary))

    def fixture(self, script):
        self.binary.write_text("#!/bin/sh\n" + script + "\n")
        self.binary.chmod(0o700)

    def test_roundtrip(self):
        self.fixture("""test "$#" = 2 && test "$1" = creations && test "$2" = request || exit 1
test -z "$BUNKER_SENTINEL" && test "$BUNKER_CREATIONS_PORT" = 14310 || exit 2
test "$(/bin/cat)" = '{"version":1,"action":"drafts"}' || exit 3
echo '{"version":1,"action":"drafts"}'""")
        expected = {"version": 1, "action": "drafts"}
        self.assertEqual(self.client.request({"action": "drafts"}), expected)
        self.assertEqual(asyncio.run(self.client.request_async({"action": "drafts"})), expected)
        for q in ({"action": "discard"}, {"action": "drafts", "actor": "codex"},
                  {"action": "claim", "account": "0x" + "0" * 40, "poolId": "0x" + "1" * 64}):
            with self.assertRaisesRegex(CreationsError, "Invalid"):
                self.client.request(q)

    def test_invalid_reply(self):
        for response in ('{"version":1,"action":"resume"}', '{"version":1,"action":"drafts","action":"drafts"}',
                         '{"version":1,"action":"drafts","reviewUrl":"https://example.invalid/"}', '{}{}'):
            self.fixture(f"/bin/cat >/dev/null\necho '{response}'")
            with self.assertRaisesRegex(CreationsError, "^Unexpected Creations reply$"):
                self.client.request({"action": "drafts"})

    def test_claim_review(self):
        account, pool = "0x" + "1" * 40, "0x" + "2" * 64
        q = {"action": "claim", "account": account, "poolId": pool}
        link = f"http://127.0.0.1:14310/#/admin/{pool}/fees"

        def claim(url, balance):
            market = {"creator": account, "poolId": pool, "agentId": "0x" + "3" * 64,
                      "token": "0x" + "4" * 40, "name": "Nova", "symbol": "NV",
                      "earned": balance, "claimed": "0", "claimable": balance}
            response = json.dumps({"version": 1, "action": "claim", "markets": [market], "reviewUrl": url})
            self.fixture(f"/bin/cat >/dev/null\necho '{response}'")
            return self.client.request(q)

        self.assertEqual(claim(link, "0.000000000000000001")["reviewUrl"], link)
        with self.assertRaises(CreationsError):
            claim(link, "0.000")
        with self.assertRaises(CreationsError):
            claim(link.replace(pool, "another"), "1")

    def test_bounds_and_cancellation(self):
        self.fixture("exec /bin/sleep 3")
        with self.assertRaisesRegex(CreationsError, "timed out"):
            self.client.request({"action": "drafts"}, timeout=0.1)

        async def cancel():
            task = asyncio.create_task(self.client.request_async({"action": "drafts"}))
            await asyncio.sleep(.05)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        asyncio.run(cancel())
        self.fixture("exec /bin/dd if=/dev/zero bs=1024 count=700")
        with self.assertRaisesRegex(CreationsError, "^Unexpected Creations reply$"):
            self.client.request({"action": "drafts"})
