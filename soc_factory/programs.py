"""Finding a program by name, safely.

Windows looks in the current folder first for a bare program name, so `shutil.which("az")` would run an `az.cmd` that someone put in
the project folder, with the SOC's rights. `find_program` looks only in the absolute folders on PATH, never the current folder, and
returns the program's full path.
"""

import os
from pathlib import Path


def find_program(name: str) -> str | None:
    """The full path of a program on PATH, never one in the current folder; None when there is none."""
    try:
        here = Path.cwd().resolve()
    except OSError:
        here = None
    endings = [e.lower() for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if e] if os.name == "nt" else [""]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip().strip('"')
        if not folder or not os.path.isabs(folder):
            continue  # "." and relative entries mean the current folder
        try:
            where = Path(folder).resolve()
        except OSError:
            continue
        if where == here:
            continue
        for ending in endings:
            found = where / f"{name}{ending}"
            if found.is_file() and (os.name == "nt" or os.access(found, os.X_OK)):
                return str(found)
    return None
