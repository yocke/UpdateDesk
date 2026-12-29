"""Write manifest.txt and manifest.txt.sig next to an UpdateDesk.exe.

The private release key stays in the settings folder. It is not written here.
"""
import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'vendor'))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import desk

def main():
    if len(sys.argv) != 2:
        raise SystemExit('Usage: sign_release.py UpdateDesk.exe')
    exe_path = Path(sys.argv[1])
    exe = exe_path.read_bytes()
    if not exe.startswith(b'MZ'):
        raise SystemExit('That file is not the UpdateDesk program.')
    key_path = Path.home() / '.ssh' / 'updatedesk' / 'release.key'
    seed = key_path.read_bytes()
    if len(seed) != 32:
        raise SystemExit('The release key is not usable.')
    private = Ed25519PrivateKey.from_private_bytes(seed)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw).hex()
    del seed
    if public != desk.RELEASE_PUBLIC:
        raise SystemExit('The release key does not match the program.')
    manifest = desk.release_manifest(exe)
    signature = base64.b64encode(private.sign(manifest)) + b'\n'
    folder = exe_path.parent
    (folder / 'manifest.txt').write_bytes(manifest)
    (folder / 'manifest.txt.sig').write_bytes(signature)
    print('Wrote manifest.txt and manifest.txt.sig')

if __name__ == '__main__':
    main()
