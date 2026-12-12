# SPDX-License-Identifier: AGPL-3.0-only
"""Operator-approved release provisioning, separate from assessment networking.

Fetches only fixed official release inputs. No target, scope, credential, model,
Docker, PATH or production configuration is accepted or transmitted here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit
import urllib.request
import zipfile


VERSIONS={"httpx":"1.9.0","subfinder":"2.17.0","dnsx":"1.3.1","katana":"1.8.0"}
ALLOWED_HOSTS={"github.com","api.github.com","release-assets.githubusercontent.com",
    "objects.githubusercontent.com","pypi.org","files.pythonhosted.org"}


def asset_filename(name: str) -> str:
    """Release metadata must never choose a path outside the approved cache."""
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,199}', name) or '..' in name:
        raise ValueError("Unsupported release asset filename")
    return name


def checked_url(url: str) -> str:
    """Do not let release metadata or redirects select an arbitrary endpoint."""
    p=urlsplit(url)
    if (p.scheme!="https" or p.hostname not in ALLOWED_HOSTS or p.port not in {None,443}
            or p.username or p.password or p.fragment or any(ord(c) <= 32 for c in url)):
        raise ValueError("Provisioning URL is outside the fixed official-source boundary")
    return url


class OfficialRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return super().redirect_request(req,fp,code,msg,headers,checked_url(newurl))


def download(url: str, path: Path, expected: str, maximum: int) -> None:
    """Keep exact bounded bytes; reusing a cached input requires the same hash."""
    checked_url(url)
    if not re.fullmatch(r"[0-9a-f]{64}",expected):raise ValueError("Missing upstream digest")
    if path.exists():
        if path.stat().st_size > maximum:raise ValueError("Existing cached input exceeds limit")
        if hashlib.sha256(path.read_bytes()).hexdigest()!=expected:raise ValueError("Existing cached input differs")
        return
    path.parent.mkdir(parents=True,exist_ok=True)
    # Artifact retrieval must honor the platform's configured/reviewed proxy.
    # Disabling it would attempt forbidden direct egress in managed runners.
    opener=urllib.request.build_opener(OfficialRedirects())
    request=urllib.request.Request(url,headers={"User-Agent":"Prometheus-approved-input-review"})
    digest=hashlib.sha256();count=0
    with opener.open(request,timeout=30) as response,path.open('xb') as output:
        while block:=response.read(65536):
            count+=len(block)
            if count>maximum:raise ValueError("Release input exceeds the bounded download contract")
            digest.update(block);output.write(block)
    if digest.hexdigest()!=expected:
        raise ValueError("Downloaded release input does not match its upstream digest")


def provision(metadata_root: Path, root: Path) -> list[dict]:
    """Install only approved Go release binaries; preserve all existing inputs."""
    records=[]
    for tool,version in VERSIONS.items():
        release=json.loads((metadata_root/(tool+'-release.json')).read_text(encoding='utf-8-sig'))
        if release['tag_name']!='v'+version:raise ValueError("Release tag differs from operator-approved version")
        assets=release['assets']
        checksum_assets=[a for a in assets if 'checksums' in a['name']]
        if len(checksum_assets)!=1:raise ValueError("Release has no unique checksum asset")
        checksum=checksum_assets[0]
        cache=root/'cache'/tool/version
        checksum_path=cache/asset_filename(checksum['name'])
        download(checksum['browser_download_url'],checksum_path,checksum['digest'].removeprefix('sha256:'),1_000_000)
        expected_checksums={}
        for line in checksum_path.read_text(encoding='utf-8').splitlines():
            match=re.fullmatch(r'([0-9a-f]{64})\s+\*?(\S+)',line)
            if match:expected_checksums[match.group(2)]=match.group(1)
        for platform in ('windows','linux'):
            name=f'{tool}_{version}_{platform}_amd64.zip'
            matches=[a for a in assets if a['name']==name]
            if len(matches)!=1:raise ValueError("Approved platform archive is unavailable")
            asset=matches[0]
            expected=asset['digest'].removeprefix('sha256:')
            if expected_checksums.get(name)!=expected:raise ValueError("API digest and release checksum disagree")
            archive=cache/name
            download(asset['browser_download_url'],archive,expected,100_000_000)
            binary_name=tool+'.exe' if platform=='windows' else tool
            with zipfile.ZipFile(archive) as z:
                entries=[i for i in z.infolist() if i.filename==binary_name]
                license_entries=[i for i in z.infolist() if i.filename.rsplit('/',1)[-1].upper() in {'LICENSE','LICENSE.MD','LICENSE.TXT'}]
                if len(entries)!=1 or entries[0].file_size>150_000_000 or len(license_entries)!=1 or license_entries[0].file_size>100_000:
                    raise ValueError("Archive binary/license layout is unsupported")
                binary=z.read(entries[0]);license_text=z.read(license_entries[0])
                if not binary.startswith(b'MZ' if platform=='windows' else b'\x7fELF'):
                    raise ValueError("Archive executable platform does not match")
            destination=(root/tool if platform=='windows' else root/'container-bin'/tool)
            destination.mkdir(parents=True,exist_ok=True)
            path=destination/binary_name
            if path.exists():
                if path.read_bytes()!=binary:raise ValueError("Refusing to replace an existing executable")
            else:path.open('xb').write(binary)
            license_path=destination/'LICENSE'
            if not license_path.exists():license_path.open('xb').write(license_text)
            record={'tool':tool,'version':version,'platform':platform,'path':str(path.resolve()),
                'binary_sha256':hashlib.sha256(binary).hexdigest(),'archive_sha256':expected,
                'license_sha256':hashlib.sha256(license_text).hexdigest(),'release':release['html_url'],
                'source':'official release API digest plus release checksum','target_execution_enabled':False}
            provenance=destination/'PROVENANCE.json'
            if not provenance.exists():provenance.open('x',encoding='utf-8').write(json.dumps(record,indent=2)+'\n')
            records.append(record)
    return records


def provision_wafw00f(metadata_root: Path, root: Path) -> dict:
    """Review/pin pure-Python wheels before installing into a separate tool venv."""
    proposal=json.loads((metadata_root/'wafw00f-dependency-proposal.json').read_text(encoding='utf-8'))
    wheels=root/'cache'/'wafw00f'/'wheels';wheels.mkdir(parents=True,exist_ok=True)
    locked=[];records=[]
    allowed={'wafw00f','requests','charset-normalizer','idna','urllib3','certifi','pysocks'}
    for item in proposal['install']:
        name=item['metadata']['name'];version=item['metadata']['version']
        canonical=name.replace('_','-').lower()
        if canonical not in allowed or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,5}',version):
            raise ValueError("Dependency proposal includes an unreviewed package/version")
        if canonical=='wafw00f' and version!='2.4.2':raise ValueError("Unexpected WAFW00F version")
        metadata_path=metadata_root/f'{canonical}-{version}-wheel-metadata.json'
        if not metadata_path.exists():
            opener=urllib.request.build_opener(OfficialRedirects())
            with opener.open(checked_url(f'https://pypi.org/pypi/{name}/{version}/json'),timeout=30) as response:
                data=response.read(2_000_001)
            if len(data)>2_000_000:raise ValueError("Package metadata exceeds limit")
            metadata_path.open('xb').write(data)
        metadata=json.loads(metadata_path.read_text(encoding='utf-8'))
        candidates=[a for a in metadata['urls'] if a['filename'].endswith('-py3-none-any.whl')]
        if len(candidates)!=1:raise ValueError("Review requires exactly one pure-Python wheel")
        asset=candidates[0];path=wheels/asset_filename(asset['filename']);expected=asset['digests']['sha256']
        download(asset['url'],path,expected,5_000_000)
        with zipfile.ZipFile(path) as z:
            licenses=[a for a in z.infolist() if a.filename.rsplit('/',1)[-1].upper().startswith(('LICENSE','COPYING'))]
            if not licenses or any(a.file_size>200_000 for a in licenses):raise ValueError("Wheel license evidence is missing or unsupported")
            license_hashes={a.filename:hashlib.sha256(z.read(a)).hexdigest() for a in licenses}
        records.append({'name':name,'version':version,'wheel':str(path.resolve()),'sha256':expected,
            'license':metadata['info'].get('license_expression') or metadata['info'].get('license'),
            'license_hashes':license_hashes,'source':f'https://pypi.org/project/{name}/{version}/'})
        locked.append(f'{name}=={version} --hash=sha256:{expected}')
    if {a['name'].replace('_','-').lower() for a in records}!=allowed:
        raise ValueError("Dependency lock is incomplete")
    lock=metadata_root/'wafw00f-requirements.lock'
    lock.open('x',encoding='utf-8').write('\n'.join(locked)+'\n')
    (metadata_root/'wafw00f-reviewed-wheels.json').open('x',encoding='utf-8').write(json.dumps(records,indent=2)+'\n')
    env_root=root/'wafw00f'
    if env_root.exists():raise ValueError("Refusing to replace an existing tool environment")
    subprocess.run([sys.executable,'-m','venv',str(env_root)],check=True,timeout=120)
    python=env_root/('Scripts/python.exe' if sys.platform=='win32' else 'bin/python')
    subprocess.run([str(python),'-m','pip','--isolated','install','--disable-pip-version-check',
        '--no-index','--no-deps','--require-hashes','--find-links',str(wheels.resolve()),'-r',str(lock.resolve())],
        check=True,timeout=120)
    executable=env_root/('Scripts/wafw00f.exe' if sys.platform=='win32' else 'bin/wafw00f')
    record={'tool':'wafw00f','version':'2.4.2','path':str(executable.resolve()),
        'binary_sha256':hashlib.sha256(executable.read_bytes()).hexdigest(),
        'lock_sha256':hashlib.sha256(lock.read_bytes()).hexdigest(),'packages':records,
        'core_environment_changed':False,'target_execution_enabled':False}
    (env_root/'PROVENANCE.json').open('x',encoding='utf-8').write(json.dumps(record,indent=2)+'\n')
    return record


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--metadata-root',type=Path,required=True)
    parser.add_argument('--root',type=Path,default=Path('tools/native'))
    parser.add_argument('--operator-approved',action='store_true',required=True)
    parser.add_argument('--wafw00f',action='store_true',help='Install reviewed locked wheels in a separate optional tool environment')
    args=parser.parse_args()
    result=provision_wafw00f(args.metadata_root,args.root) if args.wafw00f else provision(args.metadata_root,args.root)
    receipt=args.metadata_root/('wafw00f-provisioning.json' if args.wafw00f else 'go-provisioning.json')
    receipt.open('x',encoding='utf-8').write(json.dumps(result,indent=2)+'\n')
    print('Verified optional input provisioning complete; no target execution enabled.')
