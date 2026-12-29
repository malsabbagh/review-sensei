"""Model tag semantics shared by Ollama CLI planning and execution."""

from __future__ import annotations


def is_ollama_cloud_tag(model: str) -> bool:
    tag = model.rsplit("/", 1)[-1].partition(":")[2]
    return tag == "cloud" or tag.endswith("-cloud")
