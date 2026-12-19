"""Shared, closed Lumi release format. No paths or endpoints from callers or release notes."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

SOURCE = 'xiaoyumuxi/Lumi'
PUBLIC = 'xiaoyumuxi/Lumi-release'
PLATFORMS = ('macOS-arm64.dmg', 'Windows-x64.exe', 'Android-arm64.apk')
DESKTOP_PLATFORMS = ('macOS-arm64', 'Windows-x64')
SUMS = 'SHA256SUMS'
PATCH_SUMS = 'SHA256SUMS.bsdiff'
UPDATE_SUMS = 'SHA256SUMS.update'
VERSION = r'(?:0|[1-9][0-9]{0,14})'
TAG = re.compile(rf'v{VERSION}\.{VERSION}\.{VERSION}')
# Pin the original, installer-only manifest, including its line endings and order.
FIRST_SUMS = '3600929bf1e58a804121042912fe7a5792776738f346bb13292644b566af75ea'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def version(tag):
    require(isinstance(tag, str) and TAG.fullmatch(tag), 'Expected vX.Y.Z')
    return tuple(map(int, tag[1:].split('.')))


def installers(tag):
    version(tag)
    return {suffix: f'Lumi-{tag[1:]}-{suffix}' for suffix in PLATFORMS}


def update_zips(tag):
    version(tag)
    return {plat: f'Lumi-{tag[1:]}-{plat}.update.zip' for plat in DESKTOP_PLATFORMS}


def update_manifests(tag):
    version(tag)
    return {plat: f'Lumi-{tag[1:]}-{plat}.update.json' for plat in DESKTOP_PLATFORMS}


NSH_PLATFORMS = {'macOS-arm64': 'macos-aarch64', 'Windows-x64': 'windows-x86_64'}
LATEST = 'latest.json'
SIGNATURE = LATEST + '.sig'
APP_ID = 'io.github.xiaoyumuxi.lumi'
WINDOWS_EXES = {'Lumi.exe', 'Lumi-ui.exe', 'lumi-core.exe', 'rill.exe',
                'lumi-tailscale.exe', 'lumi-tun-helper.exe'}


def updater_public():
    if os.getenv('GITHUB_REPOSITORY') == PUBLIC:
        return os.environ['NSH_UPDATER_PUBLIC_KEY']
    config = json.loads((Path(__file__).resolve().parent.parent / 'nsh.json').read_bytes())
    return config['updater']['publicKey']


def app_entries(zf, prefix=''):
    """Reject unsafe or ambiguous installation paths before reading any payload."""
    entries = {}
    seen = set()
    require(sum(i.file_size for i in zf.infolist()) <= 1024**3, 'Oversized app')
    for item in zf.infolist():
        path = item.filename.removeprefix(prefix)
        mode = item.external_attr >> 16
        require(item.orig_filename == prefix + path == item.filename and '\\' not in path and ':' not in path
                and not any(c in ('', '.', '..') or c.endswith((' ', '.')) for c in path.split('/'))
                and path.casefold() not in seen and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                and not mode & 0o7000, 'Unsafe app ZIP entry')
        seen.add(path.casefold())
        entries[path] = item
    for path in seen:
        parts = path.split('/')
        require(not any('/'.join(parts[:i]) in seen for i in range(1, len(parts))), 'ZIP file/directory collision')
    return entries


def windows_layout(zf, tag, public, *, native=False, baseline=False):
    """Return False only for a complete, verified legacy nested baseline."""
    entries = app_entries(zf, 'Lumi/' if native else '')
    nested = baseline and 'ui/Lumi.exe' in entries and 'Lumi-ui.exe' not in entries
    resources = 'ui/nsh/' if nested else 'nsh/'
    binaries = (WINDOWS_EXES - {'Lumi-ui.exe'} | {'ui/Lumi.exe'}) if nested else WINDOWS_EXES
    required = binaries | {resources + 'app.json', resources + 'assets/nsh-updater.json'}
    require(required <= entries.keys(), 'Incomplete Rust app')
    for path, item in entries.items():
        parts = path.casefold().split('/')
        require(parts[0] not in ('lumi', 'nsh' if nested else 'ui')
                and 'bundle.nshc' not in parts and 'nexa-core.exe' not in parts
                and (not path.lower().endswith('.exe') or path in binaries)
                and not re.search(r'[<>"|?*\x00-\x1f]', path)
                and not re.fullmatch(r'unins[0-9]{3}\.(dat|msg)', path.casefold())
                and ('nsh' not in parts or (path.startswith(resources) and parts.count('nsh') == 1)),
                'Mixed Windows app layout: ' + path)
        if path in binaries:
            require(item.file_size and (item.external_attr >> 16) & 0o111, 'Missing executable mode: ' + path)
    for name, fields in [('app.json', {'name': 'Lumi'}),
                         ('assets/nsh-updater.json', {'github': PUBLIC, 'publicKey': public})]:
        meta = json.loads(zf.read(entries[resources + name]))
        expected = dict(fields, id=APP_ID, version=tag[1:])
        require(isinstance(meta, dict) and all(meta.get(k) == v for k, v in expected.items()),
                'Wrong packaged ' + name)
    return not nested


def nsh_base(tag):
    version(tag)
    return f'https://github.com/{PUBLIC}/releases/download/{tag}'


def nsh_archives(tag):
    version(tag)
    return {'macos-aarch64': f'Lumi-{tag[1:]}-macos-aarch64.tar.gz',
            'windows-x86_64': f'Lumi-{tag[1:]}-windows-x86_64.zip'}


def nsh_previous(history, tag):
    return max((t for t, item in history.items() if (0, 1, 0) <= version(t) < version(tag)
                and stable(item) and any(a['name'] == LATEST for a in item['assets'])),
               key=version, default=None)


def nsh_names(tag, old):
    if version(tag) < (0, 1, 0):
        return set()
    names = set(nsh_archives(tag).values()) | {LATEST, SIGNATURE}
    if old:
        require((0, 1, 0) <= version(old) < version(tag), 'Invalid NSH baseline')
        names.update(f'Lumi-{tag[1:]}-{p}.from-{old[1:]}.patch' for p in nsh_archives(tag))
    return names


def verify_signature(directory, public):
    # NSH 0.10.0 signs the context and the exact JSON bytes, not a JSON reserialization.
    key = base64.b64decode(public, validate=True)
    sig = base64.b64decode((directory / SIGNATURE).read_bytes().strip(), validate=True)
    require(len(key) == 32 and len(sig) == 64, 'Invalid NSH key or signature length')
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        root = Path(tmp)
        (root / 'public.der').write_bytes(bytes.fromhex('302a300506032b6570032100') + key)
        (root / 'signature').write_bytes(sig)
        (root / 'message').write_bytes(b'nsh-updater-manifest\0' + (directory / LATEST).read_bytes())
        result = subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-keyform', 'DER',
                                 '-inkey', 'public.der', '-sigfile', 'signature', '-in', 'message'],
                                cwd=root, capture_output=True, timeout=30)
        require(result.returncode == 0, 'NSH signature verification failed (requires OpenSSL 3)')


def verify_nsh(tag, old, files, directory, public):
    verify_signature(directory, public)
    manifest = json.loads((directory / LATEST).read_bytes())
    archives = nsh_archives(tag)
    require({'id', 'version', 'platforms'} <= set(manifest) <= {'id', 'version', 'platforms', 'notes'}
            and manifest['id'] == APP_ID
            and manifest['version'] == tag[1:] and manifest['platforms'].keys() == archives.keys()
            and ('notes' not in manifest or (isinstance(manifest['notes'], str) and len(manifest['notes']) <= 8192)),
            'Invalid NSH app or platforms')
    expected = {LATEST, SIGNATURE}

    def check(name, entry):
        require(name in files and entry['url'] == nsh_base(tag) + '/' + name
                and positive(entry['size']) and entry['size'] == files[name]['size']
                and 'sha256:' + entry['sha256'] == files[name]['digest'], 'Invalid NSH asset: ' + name)
        expected.add(name)

    for platform, name in archives.items():
        entry = manifest['platforms'][platform]
        fields = {'url', 'size', 'sha256'}
        require(set(entry) in (fields, fields | {'deltas'}), 'Unexpected NSH fields')
        check(name, entry)
        if 'deltas' in entry:
            require(old and isinstance(entry['deltas'], list) and len(entry['deltas']) == 1,
                    'Unexpected NSH delta')
            delta = entry['deltas'][0]
            require(set(delta) == fields | {'base', 'result', 'from'} and delta['from'] == old[1:]
                    and all(re.fullmatch('[0-9a-f]{64}', delta[k]) for k in ('base', 'result')),
                    'Invalid NSH delta')
            check(f'Lumi-{tag[1:]}-{platform}.from-{old[1:]}.patch', delta)
            require(delta['size'] * 10 <= entry['size'] * 9, 'Oversized NSH delta')
    require(expected == files.keys() & nsh_names(tag, old), 'Orphan NSH attachment')


def worthwhile(size, full):
    return 0 < size * 10 < full * 9


def sha256(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


def api(repo, endpoint, *args, output=None):
    require(repo in (SOURCE, PUBLIC), 'Unexpected repository')
    result = subprocess.run(['gh', 'api', '--hostname', 'github.com',
                             f'repos/{repo}/releases{endpoint}', *args],
                            stdout=output or subprocess.PIPE, check=True, timeout=600)
    if output is None:
        return json.loads(result.stdout)


def releases(repo):
    pages = api(repo, '?per_page=100', '--paginate', '--slurp')
    found = {}
    for page in pages:
        for item in page:
            tag = item['tag_name']
            if TAG.fullmatch(tag):
                require(tag not in found, 'Ambiguous release tag')
                found[tag] = item
    return found


def stable(item):
    return item['draft'] is False and item['prerelease'] is False and bool(item['published_at'])


def previous(history, tag):
    """Greatest lower stable numeric version containing each exact installer."""
    current = version(tag)
    result = {}
    for old in sorted(history, key=version, reverse=True):
        item = history[old]
        if version(old) >= current or not stable(item):
            continue
        names = {a['name'] for a in item['assets']}
        for suffix, name in installers(old).items():
            if name in names and suffix not in result:
                result[suffix] = old
        if len(result) == len(PLATFORMS):
            break
    return result


def previous_update(history, tag):
    """Greatest lower stable numeric version containing each desktop .update.zip."""
    current = version(tag)
    result = {}
    for old in sorted(history, key=version, reverse=True):
        item = history[old]
        if version(old) >= current or not stable(item):
            continue
        names = {a['name'] for a in item['assets']}
        # The TSX/nexa-core installation predates the Rust desktop layout.
        if version(old) < (0, 1, 0) <= current:
            continue
        for plat, name in update_zips(old).items():
            if name in names and plat not in result:
                result[plat] = old
        if len(result) == len(DESKTOP_PLATFORMS):
            break
    return result


def patch_names(history, tag):
    full = installers(tag)
    return {f'{full[s]}.from-{old[1:]}.bsdiff': full[s]
            for s, old in previous(history, tag).items()}


def update_delta_names(history, tag):
    full = update_zips(tag)
    return {f'Lumi-{tag[1:]}-{plat}.from-{old[1:]}.update.zip': full[plat]
            for plat, old in previous_update(history, tag).items()}


def positive(value):
    return type(value) is int and value > 0


def assets(repo, item, allowed):
    tag = item['tag_name']
    version(tag)
    require(positive(item['id']), 'Invalid release id')
    files = {}
    for a in item['assets']:
        name = a['name']
        require(name in allowed and name not in files, 'Duplicate or unexpected asset')
        require(positive(a['id']) and a['state'] == 'uploaded' and positive(a['size'])
                and re.fullmatch('sha256:[a-f0-9]{64}', a.get('digest') or ''),
                'Incomplete asset: ' + name)
        require(a['url'] == f"https://api.github.com/repos/{repo}/releases/assets/{a['id']}",
                'Invalid API asset URL')
        base = f'https://github.com/{repo}/releases/download/'
        url = a['browser_download_url']
        # GitHub may use a temporary tag for unpublished drafts. Never fetch that URL.
        require(url == base + tag + '/' + name or
                (repo in (SOURCE, PUBLIC) and item['draft'] is True and re.fullmatch(
                    re.escape(base) + r'untagged-[0-9a-f]+/' + re.escape(name), url)),
                'Invalid asset URL')
        if name == LATEST:
            require(a['size'] <= 16384, 'Oversized manifest')
        elif name in (SUMS, PATCH_SUMS, UPDATE_SUMS, SIGNATURE):
            require(a['size'] <= 4096, 'Oversized manifest')
        elif name.endswith('.update.json'):
            require(a['size'] <= 4 * 1024 * 1024, 'Oversized update manifest')
        files[name] = a
    return files


def download(asset, directory):
    path = directory / asset['name']
    with path.open('xb') as file:
        api(SOURCE, f"/assets/{asset['id']}", '-H', 'Accept: application/octet-stream', output=file)
    require(path.stat().st_size == asset['size'] and 'sha256:' + sha256(path) == asset['digest'],
            'Download mismatch: ' + path.name)
    return path


def check_sums(files, manifest, names, directory):
    path = download(files[manifest], directory)
    lines = path.read_bytes().decode('ascii').split('\n')
    if lines[-1] == '':
        lines.pop()
    expected = [files[name]['digest'][7:] + '  ' + name for name in names]
    require(expected and sorted(lines) == sorted(expected), 'Invalid ' + manifest)


def source_files(history, tag, directory, *, baseline=False, public=None):
    item = history[tag]
    require(item['tag_name'] == tag and stable(item), 'Not a published stable release')
    full = set(installers(tag).values())
    patches = patch_names(history, tag) if tag != 'v0.0.1' else {}
    uzips = set(update_zips(tag).values())
    umanifests = set(update_manifests(tag).values())
    udeltas = update_delta_names(history, tag) if tag != 'v0.0.1' else {}
    allowed = full | patches.keys() | uzips | umanifests | udeltas.keys() | {SUMS, PATCH_SUMS, UPDATE_SUMS}
    old = nsh_previous(history, tag)
    native = nsh_names(tag, old)
    files = assets(SOURCE, item, allowed | native)
    require(SUMS in files and (baseline or full <= files.keys()), 'Missing installers or SHA256SUMS')
    if tag == 'v0.0.1':
        require(files[SUMS]['digest'] == 'sha256:' + FIRST_SUMS and PATCH_SUMS not in files and UPDATE_SUMS not in files,
                'Changed legacy release')
    directory.mkdir(exist_ok=True)
    check_sums(files, SUMS, full & files.keys(), directory)
    if native:
        require({LATEST, SIGNATURE} | uzips <= files.keys(), 'Incomplete NSH release')
        if public is None:
            public = updater_public()
        for name in (LATEST, SIGNATURE):
            download(files[name], directory)
        verify_nsh(tag, old, files, directory, public)
    for name in patches.keys() & files.keys():
        require(worthwhile(files[name]['size'], files[patches[name]]['size']), 'Oversized patch')
    if PATCH_SUMS in files:
        check_sums(files, PATCH_SUMS, patches.keys() & files.keys(), directory)
    for name in udeltas.keys() & files.keys():
        require(worthwhile(files[name]['size'], files[udeltas[name]]['size']), 'Oversized update delta')
    if UPDATE_SUMS in files:
        update_members = (uzips | umanifests | udeltas.keys()) & files.keys()
        check_sums(files, UPDATE_SUMS, update_members, directory)
    return files


def upload_missing(repo, item, existing, paths):
    """Never delete or overwrite. Check every conflict before the first upload."""
    pending = []
    for path in paths:
        if path.name in existing:
            asset = existing[path.name]
            require(asset['digest'] == 'sha256:' + sha256(path) and asset['size'] == path.stat().st_size,
                    'Conflicting asset: ' + path.name)
        else:
            pending.append(path)
    require(not pending or not item.get('immutable'), 'Immutable release: cannot append assets')
    for path in pending:  # The manifest/sums file is deliberately uploaded last.
        subprocess.run(['gh', 'release', 'upload', item['tag_name'], str(path),
                        '-R', 'github.com/' + repo], check=True, timeout=600)


def verify_uploaded(repo, original, expected):
    item = api(repo, f"/{original['id']}")
    require(item['tag_name'] == original['tag_name'] and item['id'] == original['id']
            and item['draft'] is original['draft'] and item['prerelease'] is False
            and (item['draft'] is True or stable(item)),
            'Release changed during upload')
    actual = assets(repo, item, expected)
    require({name: a['digest'] for name, a in actual.items()} == expected, 'Uploaded digests differ')
    return item
