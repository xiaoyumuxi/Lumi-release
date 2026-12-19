"""Mirror one stable Lumi tag; run in Lumi-release CI or locally with gh."""
import argparse
import json
import os
from pathlib import Path
import tempfile

import release_assets as ra

NOTES = ('穿过雨幕，遇见晨光。\n\nmacOS Apple Silicon：.dmg · Windows x64：.exe · Android arm64：.apk'
         '\n\n使用 SHA256SUMS 校验安装包；如有增量补丁，请使用 SHA256SUMS.bsdiff 校验补丁。')


def mirror(tag):
    if os.getenv('GITHUB_ACTIONS'):
        ra.require(os.getenv('GITHUB_REPOSITORY') == ra.PUBLIC and os.getenv('GITHUB_REF') == 'refs/heads/main',
                   'Mirror writes belong to Lumi-release main only')
    if tag is not None:
        ra.version(tag)
    history = ra.releases(ra.SOURCE)
    public = ra.releases(ra.PUBLIC)
    scheduled = tag is None
    if scheduled:
        tag = max((t for t, item in history.items() if ra.stable(item)), key=ra.version)
    sync_tag(history, public, tag, include_bases=scheduled)


def sync_tag(history, public, tag, *, include_bases=False):
    full = set(ra.installers(tag).values()) | {ra.SUMS}
    uzips = set(ra.update_zips(tag).values())
    umanifests = set(ra.update_manifests(tag).values())
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        files = ra.source_files(history, tag, root)
        # source_files has verified the signature and bound the manifest to this tag.
        notes = json.loads((root / ra.LATEST).read_bytes()).get('notes', '').strip() if ra.LATEST in files else ''
        body = NOTES + '\n\n' + notes if notes else NOTES

        def needs_notes(item):
            return bool(notes) and (item.get('body') or '').replace('\r\n', '\n').strip() == NOTES

        expected = {name: a['digest'] for name, a in files.items()}
        bsdiff_patches = {n for n in files if n.endswith('.bsdiff') and n != ra.PATCH_SUMS}
        ra.require(bool(bsdiff_patches) == (ra.PATCH_SUMS in files), 'Incomplete patch set; retry after delta job')
        update_extras = {n for n in files if n in umanifests or n.endswith('.update.zip') and '.from-' in n}
        if update_extras:
            ra.require(ra.UPDATE_SUMS in files, 'Incomplete update set; retry after delta job')
        target = public.get(tag)
        existing = {}
        if target:
            ra.require(target['prerelease'] is False and (ra.stable(target) or
                       (target['draft'] is True and target['name'] == 'Lumi ' + tag and target['body'] == NOTES)),
                       'Not a stable release or recognized mirror draft')
            existing = ra.assets(ra.PUBLIC, target, expected)
            for name, a in existing.items():
                ra.require(a['digest'] == expected[name] and a['size'] == files[name]['size'],
                           'Conflicting mirror asset: ' + name)

        paths = []
        fetched = {ra.SUMS, ra.PATCH_SUMS, ra.UPDATE_SUMS, ra.LATEST, ra.SIGNATURE}
        last = {ra.PATCH_SUMS, ra.UPDATE_SUMS, ra.LATEST}
        for name in sorted(files, key=lambda n: (n not in full and n not in uzips, n in last, n)):
            if name in existing:
                continue
            path = root / name if name in fetched else ra.download(files[name], root)
            if name in bsdiff_patches:
                with path.open('rb') as stream:
                    header = stream.read(32)
                full_size = files[name.split('.from-')[0]]['size']
                ra.require(len(header) == 32 and header[:8] == b'BSDIFF40' and
                           int.from_bytes(header[24:], 'little') == full_size, 'Invalid patch header')
            paths.append(path)
        # Clients also verify their cached installer against the previous PUBLIC tag.
        # Bootstrap only direct dependencies after validating the latest source data.
        if include_bases:
            bases = {old for suffix, old in ra.previous(history, tag).items()
                     if f'{ra.installers(tag)[suffix]}.from-{old[1:]}.bsdiff' in bsdiff_patches}
            for old in sorted(bases, key=ra.version):
                sync_tag(history, public, old)
        if target and ra.stable(target) and not paths and not needs_notes(target):
            print(tag, 'already synchronized')
            return
        ra.verify_uploaded(ra.SOURCE, history[tag], expected)
        if not target:
            target = ra.api(ra.PUBLIC, '', '-f', 'tag_name=' + tag, '-F', 'draft=true',
                            '-f', 'name=Lumi ' + tag, '-f', 'body=' + NOTES)
            ra.require(target['draft'] is True and target['tag_name'] == tag and
                       ra.positive(target['id']) and not target['assets'], 'Unexpected new draft')
        ra.upload_missing(ra.PUBLIC, target, existing, paths)
        verified = ra.verify_uploaded(ra.PUBLIC, target, expected)
        add_notes = needs_notes(verified)
        fields = ['-f', 'body=' + body] if add_notes else []
        if verified['draft']:
            ra.require(verified['name'] == 'Lumi ' + tag and verified['body'] == NOTES, 'Draft changed')
            latest = not any(ra.stable(r) and ra.version(t) > ra.version(tag) for t, r in public.items())
            fields.extend(['-F', 'draft=false', '-f', 'make_latest=' + str(latest).lower()])
        if fields:
            ra.api(ra.PUBLIC, f"/{verified['id']}", '-X', 'PATCH', *fields)
            verified = ra.verify_uploaded(ra.PUBLIC, dict(verified, draft=False), expected)
            if add_notes:
                ra.require(verified['body'].replace('\r\n', '\n').strip() == body.replace('\r\n', '\n'),
                           'Mirrored release notes differ')
        ra.require(ra.stable(verified), 'Mirror not published')
        print(tag, 'synchronized and verified')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tag', nargs='?')
    parser.add_argument('--latest', action='store_true', help='sync highest stable version')
    args = parser.parse_args()
    if bool(args.tag) == args.latest:
        parser.error('Specify one vX.Y.Z or --latest')
    mirror(args.tag)
