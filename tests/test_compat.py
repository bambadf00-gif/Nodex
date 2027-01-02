"""Test-only alias to the production runtime compatibility module."""

from backend.app import runtime as main
from backend.app import runtime as _runtime

globals().update(_runtime.__dict__)
