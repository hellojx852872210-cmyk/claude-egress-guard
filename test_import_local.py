import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from isolation import import_local


class RollbackSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name).resolve()
        self.support = base / 'support'
        self.outside = base / 'real-home'
        (self.support / 'home').mkdir(parents=True)
        (self.outside / 'llm-wiki').mkdir(parents=True)
        (self.outside / 'llm-wiki' / 'note.md').write_text('keep')
        os.symlink(self.outside / 'llm-wiki', self.support / 'home' / 'llm-wiki')
        self.patch = mock.patch.object(import_local, 'SUPPORT', self.support)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def manifest(self, paths):
        path = self.support / 'm.json'
        path.write_text(json.dumps({'created': [str(p) for p in paths]}))
        return path

    def test_rejects_support_root_dotdot_and_symlinked_parents(self):
        for bad in [self.support, self.support / 'home' / '..' / '..' / 'real-home',
                    self.support / 'home' / 'llm-wiki' / 'note.md']:
            with self.assertRaises(SystemExit):
                import_local.rollback(self.manifest([bad]))
        self.assertTrue((self.outside / 'llm-wiki' / 'note.md').exists())

    def test_link_rollback_removes_only_the_link(self):
        removed = import_local.rollback(self.manifest([self.support / 'home' / 'llm-wiki']))
        self.assertEqual(removed, 1)
        self.assertFalse((self.support / 'home' / 'llm-wiki').is_symlink())
        self.assertTrue((self.outside / 'llm-wiki' / 'note.md').exists())


if __name__ == '__main__':
    unittest.main()
