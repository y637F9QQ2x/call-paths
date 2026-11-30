"""Binary Ninja entry point for Call Paths.

Binary Ninja imports this folder as a package under a name it chooses, so every
import below is relative.
"""

try:
    from .call_paths.plugin import register as _r

    _r()
except ImportError:
    pass
