import base64
import http.client
import io
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import MagicMock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import build as b
import publish as p

ENV={'GITHUB_REPOSITORY':b.REPOSITORY,'GITHUB_REF':'refs/heads/main',
     'GITHUB_EVENT_NAME':'push','GITHUB_SHA':'a'*40}

class Publication(unittest.TestCase):
    def fixture(self, path):
        files={'override.js':b'fixture', 'guard.yaml':b'{}', 'clash-overlay.zip':b'PK\x03\x04\xff\x00',
               'sources.lock.json':b'{}','source_stats.json':b'{}','THIRD_PARTY.md':b'test',
               'manifest.json':b.json_bytes({'config_sha256':b.digest(b'fixture'),'source_files_sha256':{}})}
        files['SHA256SUMS']=b.checksum_files(files)
        for name,data in files.items(): (path/name).write_bytes(data)
        return files

    def test_hash_corruption_and_extra_file_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp); files=self.fixture(path)
            self.assertEqual(p.verified_files(path),files)
            (path/'clash-overlay.zip').write_bytes(b'bad')
            with self.assertRaises(b.BuildError): p.verified_files(path)
            self.fixture(path); (path/'private.yaml').write_text('do not publish')
            with self.assertRaises(b.BuildError): p.verified_files(path)

    def test_inner_symlink_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp); self.fixture(path)
            target=path/'override.js'; target.unlink()
            outside=Path(tmp)/'outside.js'; outside.write_bytes(b'fixture')
            target.symlink_to(outside)
            with self.assertRaisesRegex(b.BuildError, 'Symlink artifact'): p.verified_files(path)

    def fake_api(self, *, advance=False):
        calls=[]; reads=0
        def api(path,payload=None,method=None,missing_ok=False):
            nonlocal reads
            calls.append((path,payload,method))
            if path=='git/ref/heads/main':
                reads+=1
                return {'object':{'sha':('b' if advance and reads>1 else 'a')*40}}
            if path=='git/ref/heads/release':
                return None if missing_ok else {'object':{'sha':'c'*40}}
            if path=='git/blobs': return {'sha':'d'*40}
            if path=='git/trees': return {'sha':'e'*40}
            if path=='git/commits': return {'sha':'c'*40}
            if path=='git/refs': return {}
            raise AssertionError(path)
        return api,calls

    def test_binary_zip_published_as_base64_and_readback(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,ENV):
            path=Path(tmp); files=self.fixture(path); api,calls=self.fake_api()
            with patch('publish.api',side_effect=api): self.assertEqual(p.publish(path)['status'],'published')
            blob=next(payload for target,payload,_ in calls if target=='git/blobs')
            self.assertEqual(base64.b64decode(blob['content']),files['clash-overlay.zip'])
            self.assertEqual(blob['encoding'],'base64')

    def test_concurrent_main_advance_cannot_move_release(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,ENV):
            path=Path(tmp); self.fixture(path); api,calls=self.fake_api(advance=True)
            with patch('publish.api',side_effect=api):
                with self.assertRaises(b.BuildError): p.publish(path)
            self.assertFalse(any(target.startswith('git/refs') for target,_,_ in calls))

    def test_pr_never_publishes(self):
        with patch.dict(os.environ,ENV|{'GITHUB_EVENT_NAME':'pull_request'}),patch('publish.api') as api:
            with self.assertRaises(b.BuildError): p.publish(Path('unused'))
            api.assert_not_called()

    def _response(self, payload):
        resp = MagicMock()
        resp.__enter__.return_value = io.BytesIO(json.dumps(payload).encode())
        return resp

    def _http_error(self, code):
        err = urllib.error.HTTPError('https://api.github.com/x', code, '', {}, None)
        self.addCleanup(err.close)
        return err

    def test_api_retries_transient_get_but_never_retries_writes(self):
        with patch.dict(os.environ, {'GITHUB_TOKEN': 'test-token'}):
            with patch.object(p.urllib.request, 'urlopen',
                              side_effect=[http.client.RemoteDisconnected('closed'), self._http_error(502),
                                           self._response({'object': {'sha': 'a'*40}})]) as urlopen, \
                 patch.object(p.time, 'sleep') as sleep:
                self.assertEqual(p.api('git/ref/heads/main')['object']['sha'], 'a'*40)
                self.assertEqual(urlopen.call_count, 3)
                self.assertEqual([c.args[0] for c in sleep.call_args_list], [2, 8])

            for exc in (self._http_error(404), ssl.SSLError()):
                with patch.object(p.urllib.request, 'urlopen', side_effect=exc) as urlopen, \
                     patch.object(p.time, 'sleep') as sleep, self.assertRaises((b.BuildError, ssl.SSLError)):
                    p.api('git/ref/heads/main')
                self.assertEqual(urlopen.call_count, 1)
                sleep.assert_not_called()

            for exc in (http.client.RemoteDisconnected('closed'), self._http_error(502)):
                with patch.object(p.urllib.request, 'urlopen', side_effect=exc) as urlopen, \
                     patch.object(p.time, 'sleep') as sleep, self.assertRaises((b.BuildError, OSError)):
                    p.api('git/refs/heads/release', {'sha': 'c'*40, 'force': False}, method='PATCH')
                self.assertEqual(urlopen.call_count, 1)
                sleep.assert_not_called()

    def test_release_readback_retries_only_stale_parent_and_rejects_unexpected_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp); self.fixture(path)

            def run_case(readbacks):
                idx = 0
                patched = False
                def fake(target, payload=None, method=None, missing_ok=False):
                    nonlocal idx, patched
                    if target == 'git/ref/heads/main': return {'object': {'sha': 'a'*40}}
                    if target == 'git/ref/heads/release':
                        if not patched: return {'object': {'sha': 'b'*40}}
                        sha = readbacks[idx]; idx += 1
                        return {'object': {'sha': sha}}
                    if target == 'git/blobs': return {'sha': 'd'*40}
                    if target == 'git/trees': return {'sha': 'e'*40}
                    if target == 'git/commits/' + 'b'*40: return {'tree': {'sha': '9'*40}}
                    if target == 'git/commits': return {'sha': 'c'*40}
                    if target == 'git/refs/heads/release':
                        patched = True; return {}
                    raise AssertionError(target)
                return fake

            with patch.dict(os.environ, ENV), patch('publish.api', side_effect=run_case(['b'*40, 'b'*40, 'c'*40])), \
                 patch.object(p.time, 'sleep') as sleep:
                self.assertEqual(p.publish(path)['status'], 'published')
                self.assertEqual([c.args[0] for c in sleep.call_args_list], [1, 3])

            with patch.dict(os.environ, ENV), patch('publish.api', side_effect=run_case(['b'*40, 'b'*40, 'b'*40])), \
                 patch.object(p.time, 'sleep') as sleep:
                with self.assertRaisesRegex(b.BuildError, 'Release readback mismatch'):
                    p.publish(path)
                self.assertEqual([c.args[0] for c in sleep.call_args_list], [1, 3])

            with patch.dict(os.environ, ENV), patch('publish.api', side_effect=run_case(['f'*40])), \
                 patch.object(p.time, 'sleep') as sleep:
                with self.assertRaisesRegex(b.BuildError, 'Release readback mismatch'):
                    p.publish(path)
                sleep.assert_not_called()


if __name__=='__main__': unittest.main()
