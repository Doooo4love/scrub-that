"""Scrub secrets and PII out of logs and text before you share them."""

from .cli import scrub

__version__ = "0.1.0"
__all__ = ["scrub", "__version__"]
