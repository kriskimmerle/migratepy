"""Example: Modern Python 3.13+ compatible code."""

import shlex
import base64
import mimetypes
from collections.abc import Mapping, MutableMapping
import asyncio


def escape_shell(cmd: str) -> str:
    """Properly escape shell command."""
    return shlex.quote(cmd)


def encode_data(data: bytes) -> str:
    """Encode data as base64."""
    return base64.b64encode(data).decode()


def get_config() -> dict[str, list[int]]:
    """Uses modern type hints."""
    return {"values": [1, 2, 3]}


def maybe_value() -> str | None:
    """Uses modern union syntax."""
    return None


async def connect_to_host(host: str, port: int = 23):
    """Connect via asyncio."""
    reader, writer = await asyncio.open_connection(host, port)
    return reader, writer
