import hashlib
import importlib
import json
from pathlib import Path
import struct
import tempfile
import unittest


def fixture_archive(path):
    payload = b'old-main\x00keep-me'
    tree = {'files': {
        'main.js': {'size': 8, 'offset': '0'},
        'keep.dat': {'size': 8, 'offset': '8'},
        'native.node': {'size': 11, 'unpacked': True},
        'alias': {'link': 'main.js'},
    }}
    header = json.dumps(tree, ensure_ascii=False, separators=(',', ':')).encode()
    padded_payload = (4 + len(header) + 3) & ~3
    prefix = struct.pack('<4I', 4, padded_payload + 4, padded_payload, len(header))
    path.write_bytes(prefix + header + b'\0' * (padded_payload - 4 - len(header)) + payload)
    return payload


class AsarOverlayTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(Path('patches/asar_overlay.py').is_file(), 'Missing safe ASAR overlay writer')
        self.module = importlib.import_module('patches.asar_overlay')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.source = Path(self.temp.name) / 'source.asar'
        self.destination = Path(self.temp.name) / 'candidate.asar'
        self.payload = fixture_archive(self.source)

    def test_overlay_preserves_source_and_untouched_arena(self):
        before = self.source.read_bytes()
        self.module.overlay(self.source, self.destination, {'main.js': b'new-main-longer', 'guard/中文.cjs': b'guard'})
        archive = self.module.Archive(self.destination)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(archive.body[:len(self.payload)], self.payload)
        self.assertEqual(archive.read('main.js'), b'new-main-longer')
        self.assertEqual(archive.read('keep.dat'), b'\x00keep-me')
        self.assertEqual(archive.read('guard/中文.cjs'), b'guard')
        self.assertEqual(archive.entry('alias'), {'link': 'main.js'})
        self.assertTrue(archive.entry('native.node')['unpacked'])

    def test_integrity_is_for_member_and_header_separately(self):
        content = b'x' * 35
        result = self.module.overlay(self.source, self.destination, {'main.js': content})
        archive = self.module.Archive(self.destination)
        self.assertEqual(archive.entry('main.js')['integrity']['hash'], hashlib.sha256(content).hexdigest())
        self.assertEqual(result['header_sha256'], hashlib.sha256(archive.header_bytes).hexdigest())
        self.assertNotEqual(result['header_sha256'], hashlib.sha256(self.destination.read_bytes()).hexdigest())
        self.assertEqual(archive.body_offset % 4, 0)

    def test_rejects_inplace_existing_output_and_unsafe_paths(self):
        for destination, changes in [(self.source, {'main.js': b'x'}),
                                     (self.destination, {'../escape': b'x'}),
                                     (self.destination, {'/absolute': b'x'}),
                                     (self.destination, {'native.node': b'x'}),
                                     (self.destination, {'alias': b'x'})]:
            with self.assertRaises(ValueError):
                self.module.overlay(self.source, destination, changes)
        self.destination.write_bytes(b'user-owned-existing')
        with self.assertRaises(FileExistsError):
            self.module.overlay(self.source, self.destination, {'main.js': b'x'})
        self.assertEqual(self.destination.read_bytes(), b'user-owned-existing')

    def test_rejects_member_out_of_bounds(self):
        raw = bytearray(self.source.read_bytes())
        old = b'"offset":"0"'
        index = raw.index(old)
        raw[index:index+len(old)] = b'"offset":"9"'
        self.source.write_bytes(raw)
        with self.assertRaises(ValueError):
            self.module.Archive(self.source)


if __name__ == '__main__':
    unittest.main()
