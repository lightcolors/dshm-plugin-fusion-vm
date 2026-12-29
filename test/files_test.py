"""Exercise the same constant program sent to Linux, without an SSH service."""
import contextlib
import errno
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1]
HELPER = compile((BASE / 'src/files.py').read_bytes(), 'files.py', 'exec')


class FileTests(unittest.TestCase):
    def setUp(self):
        # Use an owned POSIX temp directory, not a user-visible shared mount:
        # the latter may emulate every file as owned by the desktop user.
        scoped = tempfile.TemporaryDirectory(prefix='dshm-vm-fixture-')
        self.addCleanup(scoped.cleanup)
        self.directory = Path(scoped.name)
        self.file = self.directory / "a ' $() 测试.txt"

    def call(self, op='read', **kw):
        raw = json.dumps(dict(op=op, path=str(self.file), **kw), ensure_ascii=False).encode()
        buffer = io.StringIO()
        with patch.object(sys, 'stdin', io.TextIOWrapper(io.BytesIO(raw))), contextlib.redirect_stdout(buffer):
            exec(HELPER, {'__name__': '__main__'})
        self.assertFalse(list(self.directory.glob('.dshm-fusion-*')))
        return json.loads(buffer.getvalue())

    def test_unicode_pages_and_newlines(self):
        text = '🧭' * 8193 + '\r\n中文\n'
        made = self.call('write', content=text)
        self.assertNotIn('error', made)
        self.assertTrue(made['created'])
        self.assertEqual(made['bytes'], len(text.encode()))
        first = self.call()
        second = self.call(offset=first['nextOffset'])
        self.assertEqual(first['revision'], second['revision'])
        self.assertEqual(first['content'] + second['content'], text)
        self.assertIsNone(second['nextOffset'])
        self.assertIn('error', self.call(offset=len(text) + 1))

    def test_create_only_and_stale_revision(self):
        self.file.write_bytes(b'old')
        revision = self.call()['revision']
        self.assertIn('error', self.call('write', content='unwanted'))
        self.file.write_bytes(b'new')
        self.assertIn('error', self.call('write', content='unwanted', revision=revision))
        self.assertEqual(self.file.read_bytes(), b'new')

    def test_update_and_empty_text(self):
        self.file.write_bytes(b'initial')
        self.file.chmod(0o750)
        previous = self.call()['revision']
        changed = self.call('write', content='', revision=previous)
        self.assertNotIn('error', changed)
        self.assertFalse(changed['created'])
        self.assertEqual(changed['revision'], self.call()['revision'])
        self.assertEqual(self.file.read_bytes(), b'')
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o750)

    def test_invalid_input_and_size(self):
        for content in [b'\xff', b'a\0b', b'a' * 262145]:
            self.file.write_bytes(content)
            self.assertIn('error', self.call())
        self.assertIn('error', self.call('write', content='x' * 262145))

    def test_symlinks_and_nonregular_files(self):
        target = self.directory / 'target'
        target.write_text('unchanged')
        self.file.symlink_to(target)
        self.assertIn('error', self.call())
        self.assertIn('error', self.call('write', content='lost', revision='0' * 64))
        self.assertEqual(target.read_text(), 'unchanged')
        self.file = self.directory
        self.assertIn('error', self.call())

    def test_hard_link_and_missing_parent(self):
        self.file.write_text('untouched')
        os.link(self.file, self.directory / 'other-name')
        self.assertIn('error', self.call('write', content='changed', revision=self.call()['revision']))
        self.file = self.directory / 'missing' / 'file'
        self.assertIn('error', self.call('write', content='missing'))
        self.assertFalse(self.file.parent.exists())

    def test_shared_folder_denied_without_overwrite_fallback(self):
        with patch.object(os, 'link', side_effect=PermissionError(errno.EPERM, 'link denied')):
            self.assertIn('虚拟机本地目录', self.call('write', content='new')['error'])
        self.assertFalse(self.file.exists())
        self.file.write_bytes(b'existing')
        revision = self.call()['revision']
        with patch.object(os, 'geteuid', return_value=self.file.stat().st_uid + 1):
            self.assertIn('共享目录', self.call('write', revision=revision, content='new')['error'])
        self.assertEqual(self.file.read_bytes(), b'existing')


if __name__ == '__main__':
    unittest.main(verbosity=2)
