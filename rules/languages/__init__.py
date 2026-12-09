"""Language-specific rule packs.

Import language modules to register their rules.
"""
# Import all language packs to make their RULES available
from . import java, python, javascript, go, csharp, generic  # noqa: F401

__all__ = ["java", "python", "javascript", "go", "csharp", "generic"]