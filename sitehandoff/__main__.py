from __future__ import annotations
import argparse,json,sys
from pathlib import Path
from .core import scan,compare,receipt

def load(path):
    p=Path(path)
    if p.stat().st_size>16*1024*1024:raise ValueError('Report too large')
    return json.loads(p.read_text(encoding='utf8'))

def write(path,obj,root=None):
    if path is None:return
    p=Path(path).resolve()
    if root is not None and p.is_relative_to(Path(root).resolve()):raise ValueError('Write reports outside the audited export')
    with open(p,'x',encoding='utf8') as f:json.dump(obj,f,indent=2,ensure_ascii=True,sort_keys=True);f.write('\n')

def display(report,severity=None):
    print('\nSITEHANDOFF  |  STATIC RELEASE PREFLIGHT')
    print(f"Files: {report['files']}  HTML: {report['html_pages']}  Local refs: {report['local_refs_checked']}  External unverified: {report['external_refs_not_fetched']}")
    print(f"{report['blockers']} BLOCKER(S)  |  {report['warnings']} WARNING(S)  |  {report['source_digest'][:16]}")
    for f in report['findings']:
        if severity and f['severity']!=severity:continue
        page=f['page'].encode('unicode_escape').decode('ascii')
        print(f"{f['severity'].upper():7} {f['rule']:20} {page}:{f['line']} [{f['id']}]\n         {f['action']}")
    print('No network requests. No HTML/JS executed. Manual review still required.')

def main(argv=None):
    p=argparse.ArgumentParser(prog='python -m sitehandoff',description='Offline static export QA and source-bound human review')
    sub=p.add_subparsers(dest='cmd',required=True)
    s=sub.add_parser('scan');s.add_argument('root');s.add_argument('--out');s.add_argument('--severity',choices=['blocker','warning'],help='Filter displayed findings only; the saved report and exit status remain complete')
    c=sub.add_parser('compare');c.add_argument('old');c.add_argument('new');c.add_argument('--out')
    r=sub.add_parser('receipt');r.add_argument('root');r.add_argument('report');r.add_argument('--reviewer',required=True);r.add_argument('--ack',action='append',default=[]);r.add_argument('--out',required=True)
    a=p.parse_args(argv)
    try:
        if a.cmd=='scan':
            obj=scan(a.root);write(a.out,obj,a.root);display(obj,a.severity);return 2 if obj['blockers'] else 0
        if a.cmd=='compare':
            obj=compare(load(a.old),load(a.new));write(a.out,obj)
            print(f"Comparison: {len(obj['new'])} new | {len(obj['resolved'])} resolved | {obj['unchanged']} unchanged")
            return 0
        obj=receipt(a.root,load(a.report),a.reviewer,a.ack);write(a.out,obj,a.root);print('Source-bound preflight receipt saved (not deployment authorization).');return 0
    except (ValueError,OSError,json.JSONDecodeError) as e:
        # Avoid leaking untrusted source or report contents on error.
        if isinstance(e,(FileExistsError,PermissionError,FileNotFoundError,json.JSONDecodeError)):
            print(f'Error: {type(e).__name__}; check the supplied paths/permissions/report format.',file=sys.stderr)
        else:print(f'Error: {e}',file=sys.stderr)
        return 1
if __name__=='__main__':raise SystemExit(main())
