"""Read-only prerequisite for the Worker package deployment command."""

import importlib.util
import subprocess
import sys

from promote_v6_stable import check_worker_deployment

if __name__ == "__main__":
    if importlib.util.find_spec("yaml") is None:
        sys.exit(
            "Worker deployment held. Install PyYAML in the python3 environment used by npm."
        )
    try:
        print(
            "Worker caller compatible with signed v6-stable", check_worker_deployment()
        )
    except (
        ValueError,
        OSError,
        LookupError,
        TypeError,
        AttributeError,
        subprocess.SubprocessError,
    ):
        sys.exit(
            "Worker deployment held. Check GitHub access, the signed stable release and the caller contract."
        )
