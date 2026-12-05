"""Probe the installed new-head reader, using only the simulated GitHub API."""

import json
import os
import sys

from review_sensei_github.v6_credential_matrix import WORKFLOW_READ_ONLY_SCOPES
from review_sensei_github.v6_finding_history import load_prior_finding_history
from review_sensei_github.v6_pilot_runner import UrllibGitHubTransport

from review_sensei.errors import ReviewInputError


def main() -> None:
    try:
        history = load_prior_finding_history(
            **json.load(sys.stdin),
            workflow_token_transport=UrllibGitHubTransport(
                token=os.environ["GITHUB_TOKEN"], api_url=os.environ["GITHUB_API_URL"]
            ),
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
        )
    except ReviewInputError as exc:
        json.dump({"diagnostic": exc.diagnostic}, sys.stdout)
        return
    json.dump(
        {
            "head": history.prior_head_sha,
            "findings": [
                {"instance": row.instance, **row.to_dict()}
                for row in history.prior_findings
            ],
        },
        sys.stdout,
    )


if __name__ == "__main__":
    main()
