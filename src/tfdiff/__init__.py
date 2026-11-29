"""Terraform Semantic Diff & Infra Risk Analyzer."""

from importlib.metadata import version

# pyproject.toml holds the version; a checkout needs `uv sync` before this resolves
__version__ = version("tf-diff")
