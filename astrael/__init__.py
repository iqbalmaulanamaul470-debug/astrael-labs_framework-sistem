"""Astrael Labs Framework System.

A real, stdlib-only assessment framework for authorized defensive and offensive
reconnaissance. See README.id.md for scope, usage, and limitations.
"""

from .models import TOOL_NAME, TOOL_VERSION

__version__ = TOOL_VERSION
__all__ = ["TOOL_NAME", "TOOL_VERSION", "__version__"]