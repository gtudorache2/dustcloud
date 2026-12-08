"""Started with Python -I from an environment's own interpreter."""
import json
import os
from pathlib import Path
import runpy
import sys

sdk, identity, script, *args = sys.argv[1:]
sys.path.insert(0, sdk)
os.environ['HOLE_DB_IDENTITY'] = identity
from hole_db import Database

sys.argv = [script, *args]
sys.path.insert(0, str(Path(script).parent))
runpy.run_path(script, run_name='__main__', init_globals={'db': Database(identity)})
