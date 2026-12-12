# SPDX-License-Identifier: AGPL-3.0-only
"""Write a new offline skill audit; never overwrite historical results."""
import argparse
import json
from pathlib import Path
from prometheus.skill_ops.audit import audit_catalog,render_audit


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--skills-directory',type=Path,default=Path('skills'))
    parser.add_argument('--json-output',type=Path,required=True)
    parser.add_argument('--markdown-output',type=Path,required=True)
    args=parser.parse_args()
    if args.json_output.exists() or args.markdown_output.exists():
        raise SystemExit('Audit output already exists; select new paths to preserve history.')
    report=audit_catalog(args.skills_directory)
    for path in (args.json_output,args.markdown_output):path.parent.mkdir(parents=True,exist_ok=True)
    args.json_output.open('x',encoding='utf-8').write(json.dumps(report,indent=2)+'\n')
    args.markdown_output.open('x',encoding='utf-8').write(render_audit(report))
    print(f"Audited {report['skill_count']} skills; no tool or assessment operation executed.")
