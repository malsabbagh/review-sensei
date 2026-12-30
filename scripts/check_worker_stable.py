"""Read-only prerequisite for the Worker package deployment command."""

import subprocess
import sys

from promote_v6_stable import check_worker_deployment

if __name__ == "__main__":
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
            "Worker deployment held. Check GitHub access, fetch the signed stable commit and verify the caller contract."
        )
