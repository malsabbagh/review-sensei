"""GitHub uses the same isolated, post-finalization comparator as the local CLI."""

from review_sensei.decision_shadow import ShadowReplayOutcome, replay_finalized_shadow

__all__ = ["ShadowReplayOutcome", "replay_finalized_shadow"]
