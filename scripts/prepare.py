"""Build patched dependency trees from the exact gitlinks in this checkout."""
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import shutil

root = Path(__file__).resolve().parents[1]
work = root / ".work"
work.mkdir(exist_ok=True)
for name in ("libhimmelblau", "msal_example"):
    rel = f"upstream/{name}"
    rev = subprocess.check_output(["git", "rev-parse", f":{rel}"], cwd=root, text=True).strip()
    archive = subprocess.check_output(["git", "archive", "--format=tar", rev], cwd=root / rel)
    with tempfile.TemporaryDirectory(dir=work) as stage:
        tree = Path(stage) / name
        tree.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive)) as files:
            files.extractall(tree, filter="data")
        subprocess.run(["git", "apply", "--directory=.", str(root / "patches" / f"{name}.patch")],
                       cwd=tree, check=True, env={**os.environ, "GIT_CEILING_DIRECTORIES": str(work)})
        dest = work / name
        if dest.exists():
            shutil.rmtree(dest)
        tree.rename(dest)
