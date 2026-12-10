"""Append replacement members to a new ASAR, preserving the original arena.

Never writes the source archive or silently replaces an existing destination.
Only packed regular members may be replaced. This is a packaging utility,
not a signature bypass or a claim that the resulting app remains vendor signed.
"""
import copy
import hashlib
import json
from pathlib import Path
import struct

MAX_HEADER = 16 * 1024 * 1024
BLOCK_SIZE = 4 * 1024 * 1024


def path_parts(path):
    if not isinstance(path, str) or not path or path.startswith('/') or '\\' in path or '\0' in path:
        raise ValueError('Invalid ASAR member path')
    parts = path.split('/')
    if any(part in ('', '.', '..') for part in parts):
        raise ValueError('Invalid ASAR member path')
    return parts


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate ASAR header property')
        result[key] = value
    return result


class Archive:
    def __init__(self, path):
        self.path = Path(path)
        self.raw = self.path.read_bytes()
        if len(self.raw) < 16:
            raise ValueError('Truncated ASAR')
        size_pickle, header_size, payload_size, json_size = struct.unpack('<4I', self.raw[:16])
        aligned_payload = (json_size + 4 + 3) & ~3
        if (size_pickle != 4 or payload_size != aligned_payload or header_size != payload_size + 4
                or json_size > MAX_HEADER or 8 + header_size > len(self.raw)):
            raise ValueError('Invalid ASAR header bounds')
        self.header_bytes = self.raw[16:16 + json_size]
        self.tree = json.loads(self.header_bytes, object_pairs_hook=unique_object)
        self.body_offset = 8 + header_size
        self.body = self.raw[self.body_offset:]
        self._validate(self.tree)

    def _validate(self, node):
        if not isinstance(node, dict) or not isinstance(node.get('files'), dict):
            raise ValueError('Invalid ASAR directory')
        for name, entry in node['files'].items():
            if len(path_parts(name)) != 1 or not isinstance(entry, dict):
                raise ValueError('Invalid ASAR entry')
            if 'files' in entry:
                self._validate(entry)
                continue
            if 'link' in entry:
                path_parts(entry['link'])
                continue
            size = entry.get('size')
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise ValueError('Invalid ASAR member size')
            if entry.get('unpacked') is True:
                continue
            offset = entry.get('offset')
            if not isinstance(offset, str) or not offset.isascii() or not offset.isdigit():
                raise ValueError('Invalid ASAR member offset')
            offset = int(offset)
            if offset > len(self.body) or size > len(self.body) - offset:
                raise ValueError('ASAR member outside body')

    def entry(self, path):
        node = self.tree
        for part in path_parts(path):
            node = node['files'][part]
        return copy.deepcopy(node)

    def read(self, path):
        entry = self.entry(path)
        if entry.get('unpacked') or 'link' in entry or 'files' in entry:
            raise ValueError('Only packed regular members can be read')
        start = int(entry['offset'])
        return self.body[start:start + entry['size']]


def member_integrity(content):
    return {
        'algorithm': 'SHA256',
        'hash': hashlib.sha256(content).hexdigest(),
        'blockSize': BLOCK_SIZE,
        'blocks': [hashlib.sha256(content[i:i + BLOCK_SIZE]).hexdigest()
                   for i in range(0, len(content), BLOCK_SIZE)],
    }


def overlay(source, destination, changes):
    source, destination = Path(source), Path(destination)
    if source.resolve() == destination.resolve() or destination.is_symlink():
        raise ValueError('Source and destination must be distinct regular paths')
    if destination.exists():
        raise FileExistsError(destination)
    archive = Archive(source)
    tree = copy.deepcopy(archive.tree)
    chunks = [archive.body]
    offset = len(archive.body)
    for path, content in sorted(changes.items()):
        if not isinstance(content, bytes):
            raise ValueError('Replacement content must be bytes')
        parts = path_parts(path)
        parent = tree
        for part in parts[:-1]:
            parent = parent['files'].setdefault(part, {'files': {}})
            if not isinstance(parent.get('files'), dict):
                raise ValueError('Cannot replace a file with a directory')
        old = parent['files'].get(parts[-1], {})
        if old.get('unpacked') or 'link' in old or 'files' in old:
            raise ValueError('Cannot replace unpacked, linked or directory members')
        parent['files'][parts[-1]] = {
            **old, 'size': len(content), 'offset': str(offset),
            'integrity': member_integrity(content),
        }
        chunks.append(content)
        offset += len(content)
    header = json.dumps(tree, ensure_ascii=False, separators=(',', ':')).encode('utf8')
    if len(header) > MAX_HEADER:
        raise ValueError('ASAR header too large')
    payload_size = (4 + len(header) + 3) & ~3
    prefix = struct.pack('<4I', 4, payload_size + 4, payload_size, len(header))
    output = prefix + header + b'\0' * (payload_size - 4 - len(header)) + b''.join(chunks)
    with destination.open('xb') as stream:
        stream.write(output)
    return {
        'source_sha256': hashlib.sha256(archive.raw).hexdigest(),
        'output_sha256': hashlib.sha256(output).hexdigest(),
        'header_sha256': hashlib.sha256(header).hexdigest(),
        'changed_members': sorted(changes),
    }
