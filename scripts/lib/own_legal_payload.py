"""Build-only legal outputs; runtime data is embedded by Rust include_bytes!."""
import hashlib
import re

NAMES = ('LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES')


def outputs(root, notice):
    documents = {name: notice if name == 'THIRD-PARTY-NOTICES' else (root / name).read_text() for name in NAMES}
    documents['PATENTS-LIBVPX'] = (root / 'packaging/licenses/libvpx/PATENTS').read_text()
    pin_path = root / 'tools/macos/aegis-network-extension/assemble-unsigned.py'
    pins = pin_path.read_text()
    for name in documents:
        digest = hashlib.sha256(documents[name].encode()).hexdigest()
        pins, count = re.subn(r"('" + re.escape(name) + r"': ')[0-9a-f]{64}(')",
                             lambda m: m[1] + digest + m[2], pins)
        if count != 1:
            raise ValueError('macOS legal pin shape changed')
    return {root / 'THIRD-PARTY-NOTICES': notice.encode(), pin_path: pins.encode()}
