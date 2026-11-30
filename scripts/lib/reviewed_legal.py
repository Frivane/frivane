"""Build-only typed, hash-pinned upstream texts outside Cargo packages."""
import hashlib
import json
from pathlib import PurePosixPath
import re
from urllib.parse import urlsplit

CATALOG = 'packaging/licenses/reviewed-upstream.json'


def load(root, held):
    document = json.loads(held(root, None, (CATALOG,), scan=False)[1][CATALOG])
    if (set(document) != {'schema', 'evidence_sha256sums', 'inputs'} or
            document['schema'] != 'aegis-reviewed-upstream-license-v1' or
            not re.fullmatch(r'[0-9a-f]{64}', document['evidence_sha256sums'])):
        raise ValueError('reviewed upstream catalog schema/digest rejected')
    texts = []
    seen = set()
    for item in document['inputs']:
        if (set(item) != {'kind', 'path', 'sha256', 'vcs_sha1', 'source_url',
                         'source_json_sha256', 'description', 'outputs'} or
                item['kind'] != 'reviewed-upstream-license' or
                not re.fullmatch(r'[0-9a-f]{40}', item['vcs_sha1']) or
                not all(re.fullmatch(r'[0-9a-f]{64}', item[key])
                        for key in ('sha256', 'source_json_sha256'))):
            raise ValueError('reviewed upstream input rejected')
        relative = item['path']
        path = PurePosixPath(relative)
        url = urlsplit(item['source_url'])
        if (relative in seen or not relative.startswith('packaging/licenses/') or
                '..' in path.parts or str(path) != relative or
                url.scheme != 'https' or not url.netloc or url.username or url.password or
                item['vcs_sha1'] not in item['source_url'] or
                not item['description'] or re.search(r'[|\r\n]', item['description'])):
            raise ValueError('reviewed upstream path/locator rejected')
        seen.add(relative)
        data = held(root, None, (relative,), scan=False)[1][relative]
        if hashlib.sha256(data).hexdigest() != item['sha256']:
            raise ValueError('reviewed upstream text hash differs')
        texts.append((item, data))
    if not texts:
        raise ValueError('empty reviewed upstream catalog')
    return texts


def outputs(root, held):
    derived = {}
    for item, data in load(root, held):
        for relative in item['outputs']:
            # Only this reviewed additive native resource is generated here.
            if relative != 'tools/macos/aegis-network-extension/legal/PATENTS-LIBVPX':
                raise ValueError('unknown reviewed upstream output')
            if relative in derived:
                raise ValueError('duplicate reviewed upstream output')
            derived[root / relative] = data
    return derived
