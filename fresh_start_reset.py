#!/usr/bin/env python3
"""Dustcloud clean slate for deployment state (not application source).

Default is report-only. Run with --apply --confirm RESET-DUSTCLOUD to remove
state located under python_env/state. Additional external deployment directories
must be named explicitly using --extra-state DIR.

Stop all peer, client, and trust processes before applying. This deliberately
never runs the application, creates certificates, or regenerates genesis.
"""
import argparse
import json
import shutil
from pathlib import Path

CONFIRM = 'RESET-DUSTCLOUD'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parent,
                        help='python_env source root; default: next to this script')
    parser.add_argument('--extra-state', type=Path, action='append', default=[],
                        help='Additional standalone runtime-state directory to wipe (repeatable)')
    parser.add_argument('--apply', action='store_true', help='Actually delete the listed state directories')
    parser.add_argument('--confirm', default='', help='Required exact token: '+CONFIRM)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    if not (root/'peer.py').is_file() or not (root/'trust_service.py').is_file():
        parser.error('--root must be the Dustcloud python_env folder containing peer.py and trust_service.py')
    targets = [root/'state', *args.extra_state]
    seen = set()
    report = []
    for p in targets:
        # No traversal through symlinks or deletion of source code.
        if p.is_symlink():
            parser.error('Refusing symlinked state directory: '+str(p))
        absolute = p.absolute()
        if absolute in seen: continue
        seen.add(absolute)
        if p != root/'state' and not p.is_absolute():
            parser.error('Extra state paths must be absolute paths: '+str(p))
        if p.exists() and not p.is_dir():
            parser.error('Expected a directory: '+str(p))
        if p.exists() and any(q.is_symlink() for q in p.rglob('*')):
            parser.error('Refusing state tree containing symlink: '+str(p))
        absolute_resolved = absolute.resolve()
        if absolute_resolved in [root, root.parent, Path('/')] or root in absolute_resolved.parents and absolute_resolved != (root/'state').resolve():
            parser.error('Refusing extra target inside source tree: '+str(p))
        if p.exists() and any((p / n).exists() for n in ('peer.py','trust_service.py','libraries','tests','.git')):
            parser.error('Target appears to contain source code: '+str(p))
        report.append({'path':str(p),'exists':p.exists(),'action':'delete' if args.apply else 'would-delete'})
    if args.apply and args.confirm != CONFIRM:
        parser.error('Destructive operation requires --confirm '+CONFIRM)
    if args.apply:
        for entry in report:
            if entry['exists']:
                shutil.rmtree(entry['path'])
                entry['status']='deleted'
            else:
                entry['status']='already-absent'
    print(json.dumps({'root':str(root),'mode':'APPLY' if args.apply else 'PREVIEW',
                      'warning':'Old issued certificates and peer identities are invalid only after all copies and all running peers are reset.',
                      'targets':report},indent=2))

if __name__ == '__main__': main()
