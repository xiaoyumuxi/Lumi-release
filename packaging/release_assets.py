"""Shared, closed Lumi release format. No paths or endpoints from callers or release notes."""
import hashlib
import json
import re
import subprocess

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
                (repo == PUBLIC and item['draft'] is True and re.fullmatch(
                    re.escape(base) + r'untagged-[0-9a-f]+/' + re.escape(name), url)),
                'Invalid asset URL')
        if name in (SUMS, PATCH_SUMS, UPDATE_SUMS):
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


def source_files(history, tag, directory, *, baseline=False):
    item = history[tag]
    require(item['tag_name'] == tag and stable(item), 'Not a published stable release')
    full = set(installers(tag).values())
    patches = patch_names(history, tag) if tag != 'v0.0.1' else {}
    uzips = set(update_zips(tag).values())
    umanifests = set(update_manifests(tag).values())
    udeltas = update_delta_names(history, tag) if tag != 'v0.0.1' else {}
    allowed = full | patches.keys() | uzips | umanifests | udeltas.keys() | {SUMS, PATCH_SUMS, UPDATE_SUMS}
    files = assets(SOURCE, item, allowed)
    require(SUMS in files and (baseline or full <= files.keys()), 'Missing installers or SHA256SUMS')
    if tag == 'v0.0.1':
        require(files[SUMS]['digest'] == 'sha256:' + FIRST_SUMS and PATCH_SUMS not in files and UPDATE_SUMS not in files,
                'Changed legacy release')
    directory.mkdir(exist_ok=True)
    check_sums(files, SUMS, full & files.keys(), directory)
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
