import asyncio
import secrets
import sys
from unittest.mock import patch

from cs_proto.application import Application
from cs_proto.store import Store

from tls_fixture import TLSFixture


class RuntimeIntegrityTests(TLSFixture):
    async def test_IT2_runtime_verifier_stops_service(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from types import SimpleNamespace

        from cs_proto import verifier
        from cs_proto.server import monitor

        directory = self.path / 'watch'
        directory.mkdir()
        database = directory / 'iot.sqlite'
        integrity = directory / 'integrity'
        key = secrets.token_bytes(32)
        integrity.write_bytes(key)
        integrity.chmod(0o600)
        store = Store(database, secrets.token_bytes(32), key)
        self.addCleanup(store.db.close)
        config = directory / 'protected.json'
        config.write_text('{}')
        manifest = directory / 'manifest.json'
        checkpoint = directory / 'checkpoint.json'
        verifier.write_json(manifest, verifier.manifest([config]))
        sleeps = []

        def tick(seconds):
            sleeps.append(seconds)
            config.write_text('{"changed": true}')

        args = ['verifier', 'verify', str(manifest), str(checkpoint), str(database),
                str(integrity), '--watch']
        with patch.object(sys, 'argv', args), patch.object(verifier, 'time', SimpleNamespace(sleep=tick)):
            with self.assertRaisesRegex(SystemExit, 'protected file mismatch'):
                verifier.main()
        self.assertEqual(sleeps, [60])
        self.assertTrue(checkpoint.with_suffix('.failed').exists())
        stop = asyncio.Event()
        stderr = StringIO()
        with redirect_stderr(stderr):
            await asyncio.wait_for(monitor(Application(store), {'checkpoint': str(checkpoint)}, stop), 2)
        self.assertTrue(stop.is_set())
        self.assertIn('Integrity check failed', stderr.getvalue())
        self.assertEqual(store.db.execute(
            'SELECT event FROM security_events ORDER BY id DESC LIMIT 1'
        ).fetchone(), ('verifier_failure',))
