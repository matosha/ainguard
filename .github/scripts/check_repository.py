"""Check local Markdown destinations and declared Cargo licence inventory."""

import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
NOTICES = ROOT / 'THIRD_PARTY_NOTICES.md'


def check_links():
    documents = sorted(ROOT.glob('*.md')) + sorted((ROOT / 'docs').rglob('*.md'))
    links = 0
    for document in documents:
        text = document.read_text(encoding='utf-8')
        for target in re.findall(r'\]\(([^)\s]+)\)', text):
            url = urlsplit(target)
            if url.scheme or url.netloc or not url.path:
                continue
            links += 1
            dest = (document.parent / unquote(url.path)).resolve()
            if not dest.is_relative_to(ROOT) or not dest.exists():
                yield f'{document.relative_to(ROOT)}: invalid local link: {target}'
    print(f'Checked {links} local destinations in {len(documents)} Markdown files.')


def check_notices():
    metadata = json.loads(subprocess.check_output(
        ['cargo', 'metadata', '--format-version', '1', '--locked'], cwd=ROOT
    ))
    packages = {(p['name'], p['version']): p['license']
                for p in metadata['packages'] if p['source']}
    lock = tomllib.loads((ROOT / 'Cargo.lock').read_text(encoding='utf-8'))
    locked = {(p['name'], p['version']) for p in lock['package'] if 'source' in p}
    if locked != packages.keys():
        yield 'Cargo.lock and Cargo metadata disagree on external packages.'
    notices = NOTICES.read_text(encoding='utf-8')
    rows = re.findall(r'^\| \[([^\]]+)\]\(https://crates.io/crates/\1/([^)]*)\) \| \2 \| `([^`]+)` \|$',
                      notices, re.MULTILINE)
    recorded = {(name, version): licence for name, version, licence in rows}
    if len(rows) != len(recorded):
        yield 'Duplicate dependency notice.'
    for key in sorted(packages.keys() | recorded.keys()):
        if key not in packages or not packages[key] or packages[key] != recorded.get(key):
            yield f'Check THIRD_PARTY_NOTICES.md for {key[0]} {key[1]}: declared licence {packages.get(key)!r}'
    print(f'Checked {len(packages)} declared dependency licences against the inventory.')


if __name__ == '__main__':
    problems = [*check_links(), *check_notices()]
    for problem in problems:
        print(problem, file=sys.stderr)
    sys.exit(bool(problems))
