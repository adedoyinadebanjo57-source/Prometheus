# SPDX-License-Identifier: AGPL-3.0-only
"""Prepare/build an optional HTTPx image from already approved local inputs.

No download, image pull, service startup or production configuration write.
The operator supplies the official release archive/checksum file and a local
immutable official Python base image ID after reviewing its provenance.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import uuid
import zipfile

from prometheus.native.host import local_docker_arguments
from prometheus.native.tools import binary_digest
from prometheus.platform_runtime import discover_executable
from prometheus.process_management import run_process


HTTPX_VERSION = "1.9.0"
ARCHIVE_NAME = f"httpx_{HTTPX_VERSION}_linux_amd64.zip"
OFFICIAL_RELEASE = f"https://github.com/projectdiscovery/httpx/releases/tag/v{HTTPX_VERSION}"


def prepare(archive: Path, checksums: Path, base_image: str, output: Path, *,
            docker_command="docker", build=False) -> dict:
    """Verify inputs before creating a minimal build context; never pull."""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}",base_image):
        raise ValueError("Supply an approved preinstalled immutable Python base image ID")
    if archive.name!=ARCHIVE_NAME or archive.stat().st_size>100_000_000 or checksums.stat().st_size>1_000_000:
        raise ValueError("Unexpected HTTPx release archive or checksum size")
    actual=binary_digest(archive)
    pairs=[]
    for line in checksums.read_text(encoding="utf-8").splitlines():
        match=re.fullmatch(r"([0-9a-f]{64})\s+\*?(\S+)",line)
        if match and match.group(2)==ARCHIVE_NAME:pairs.append(match.group(1))
    if pairs!=[actual]:
        raise ValueError("Archive does not uniquely match its official release checksum")
    with zipfile.ZipFile(archive) as z:
        binaries=[info for info in z.infolist() if info.filename=="httpx"]
        if len(binaries)!=1 or binaries[0].file_size>100_000_000:
            raise ValueError("Release archive lacks exactly one bounded native binary")
        binary=z.read(binaries[0])
        if not binary.startswith(b"\x7fELF"):
            raise ValueError("Selected binary is not the Linux build")
        licenses=[info for info in z.infolist() if info.filename.rsplit('/',1)[-1].upper() in {'LICENSE','LICENSE.MD','LICENSE.TXT'}]
        license_text=z.read(licenses[0]) if len(licenses)==1 and licenses[0].file_size<100_000 else None
        if not license_text:
            raise ValueError("Archive license must be reviewed and retained before image preparation")
    # A new directory prevents clobbering previous artifacts or accidentally
    # sending the repository as a Docker build context.
    output.mkdir(parents=True,exist_ok=False)
    context=output/'context';context.mkdir()
    (context/'httpx').write_bytes(binary)
    (context/'HTTPX-LICENSE').write_bytes(license_text)
    (context/'Dockerfile').write_text(
        f'FROM {base_image}\nCOPY --chmod=0555 httpx /opt/prometheus-tools/httpx\n'
        'COPY HTTPX-LICENSE /opt/prometheus-tools/HTTPX-LICENSE\n'
        'USER 65534:65534\nWORKDIR /tmp\n',encoding='utf-8')
    command=discover_executable(docker_command)
    if command is None:
        raise ValueError("Installed Docker CLI is unavailable")
    pin=binary_digest(Path(command))
    report={"status":"prepared_not_built","release":OFFICIAL_RELEASE,"archive_sha256":actual,
        "checksums_sha256":hashlib.sha256(checksums.read_bytes()).hexdigest(),
        "binary_sha256":hashlib.sha256(binary).hexdigest(),"base_image_id":base_image,
        "docker_executable":command,"docker_sha256":pin,
        "network_during_execution":"none","target_permission":"temporary explicitly frozen assessment only"}
    if build:
        config_dir=output/'docker-config';config_dir.mkdir()
        (config_dir/'config.json').write_text('{"auths":{}}',encoding='utf-8')
        local=('--config',str(config_dir),*local_docker_arguments())
        env={k:v for k,v in os.environ.items() if k.upper() in {'SYSTEMROOT','WINDIR','PATH','TEMP','TMP','LANG'}}
        arguments=(*local,"image","inspect",base_image,"--format","{{.Id}}")
        inspected=run_process(command,arguments,timeout_seconds=10,maximum_output_bytes=65536,environment=env)
        if inspected.exit_code!=0 or inspected.stdout.strip()!=base_image:
            raise ValueError("Approved local base image/engine unavailable; no pull was attempted")
        # Construct from the already-local immutable image ID. Unlike a FROM
        # reference, create --pull never cannot resolve/pull a base implicitly.
        name='prometheus-native-build-'+uuid.uuid4().hex
        setup="import os; os.makedirs('/opt/prometheus-tools',exist_ok=True); os.replace('/opt/httpx','/opt/prometheus-tools/httpx'); os.chmod('/opt/prometheus-tools/httpx',0o555); os.replace('/opt/HTTPX-LICENSE','/opt/prometheus-tools/HTTPX-LICENSE')"
        logs=[]
        def command_run(arguments):
            result=run_process(command,(*local,*arguments),timeout_seconds=30,maximum_output_bytes=1_000_000,environment=env)
            logs.append(result.stdout+'\n'+result.stderr)
            if result.exit_code or result.timed_out or result.output_limit_exceeded or result.output_incomplete:
                raise ValueError("Approved local image construction did not complete")
            return result.stdout.strip()
        try:
            command_run(('container','create','--name',name,'--pull','never','--network','none',
                '--label','org.prometheus.native-job='+name,'--user','0:0',
                '--cap-drop','ALL','--security-opt','no-new-privileges:true','--memory','512m',
                '--pids-limit','16','--entrypoint','/usr/local/bin/python3',base_image,'-I','-c',setup))
            command_run(('container','cp',str(context/'httpx'),name+':/opt/httpx'))
            command_run(('container','cp',str(context/'HTTPX-LICENSE'),name+':/opt/HTTPX-LICENSE'))
            command_run(('container','start','--attach',name))
            if command_run(('container','inspect',name,'--format','{{.State.ExitCode}}'))!='0':
                raise ValueError("Image preparation process did not complete")
            image=command_run(('container','commit','--change','USER 65534:65534',
                '--change','WORKDIR /tmp',name))
        finally:
            cleanup=run_process(command,(*local,'container','rm','--force',name),
                timeout_seconds=10,maximum_output_bytes=65536,environment=env)
            logs.append(cleanup.stdout+'\n'+cleanup.stderr)
            (output/'build.log').write_text('\n'.join(logs),encoding='utf-8')
            remaining=run_process(command,(*local,'container','ls','-aq','--filter','label=org.prometheus.native-job='+name),
                timeout_seconds=10,maximum_output_bytes=65536,environment=env)
            if remaining.exit_code or remaining.stdout.strip() or remaining.timed_out or remaining.output_limit_exceeded:
                raise ValueError("Native preparation-container cleanup could not be confirmed")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}",image):
            raise ValueError("Image construction returned no immutable image identity")
        report['status']='built_requires_owned_acceptance'
        report['native_tools']={"host":{"enabled":True,"image_id":image,
            "docker_executable":command,"docker_sha256":pin},
            "httpx":{"enabled":True,"container_sha256":report['binary_sha256'],"maximum_requests":1}}
    (output/'manifest.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--checksums',type=Path,required=True)
    parser.add_argument('--base-image',required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--build',action='store_true',help='Explicitly build using approved local inputs; never download/pull')
    args=parser.parse_args()
    try:print(json.dumps(prepare(args.archive,args.checksums,args.base_image,args.output,build=args.build),indent=2))
    except (OSError,ValueError,zipfile.BadZipFile) as exc:
        print(f'Native image preparation failed ({type(exc).__name__}); no production settings changed.',file=sys.stderr)
        raise SystemExit(1)
