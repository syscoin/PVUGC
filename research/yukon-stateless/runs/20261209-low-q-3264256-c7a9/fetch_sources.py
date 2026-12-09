"""Retrieve pinned upstream arithmetic, validating every file before use."""
from pathlib import Path
import hashlib
import json
import urllib.request
ROOT = Path(__file__).resolve().parent

def main():
    manifest = json.loads((ROOT / 'source-manifest.json').read_text())
    repo, commit = manifest['repository'], manifest['commit']
    for item in manifest['files']:
        relative = Path(item['path'])
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError('Invalid manifest path')
        dest = ROOT / 'vendor' / relative
        if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() == item['sha256']:
            print('verified existing', relative)
            continue
        url = f'https://raw.githubusercontent.com/{repo}/{commit}/{relative.as_posix()}'
        request = urllib.request.Request(url, headers={'User-Agent': 'bounded-stateless-research'})
        with urllib.request.urlopen(request, timeout=30) as response:
            data = response.read()
        if len(data) != item['bytes'] or hashlib.sha256(data).hexdigest() != item['sha256']:
            raise ValueError(f'Upstream content mismatch: {relative}')
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        print('retrieved and verified', relative)

if __name__ == '__main__':
    main()
