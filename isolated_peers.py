"""Create two independent source/state directories for peer integration runs.

Does not start peers, mutate an existing workspace, or copy live identities.
Usage: python isolated_peers.py /tmp/dustcloud-isolated
"""
import argparse
from pathlib import Path
import shutil


def clone_peers(destination, source=None):
    source=Path(source or Path(__file__).resolve().parent).resolve()
    destination=Path(destination).resolve()
    if source == destination or source in destination.parents:
        raise ValueError('Choose an independent output directory')
    if destination.exists() and any(destination.iterdir()):
        raise FileExistsError('Destination must be empty: ' + str(destination))
    destination.mkdir(parents=True,exist_ok=True)
    ignore=shutil.ignore_patterns('__pycache__','.pytest_cache','state','*.sqlite3','*.sqlite3-*',
                                   '*.key','*.pem','*.csr','wallet.json','peer.json','registry.json','public-registry.json')
    result=[]
    for label in ('peer-a','peer-b'):
        root=destination/label
        shutil.copytree(source,root/'software',ignore=ignore)
        (root/'state').mkdir()
        result.append(root)
    return result


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination')
    roots=clone_peers(parser.parse_args().destination)
    for root in roots:print(root)
