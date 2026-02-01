"""Example: Code that will break on Python 3.13."""

import cgi
import telnetlib
import imghdr
import pipes
import uu
import distutils
from collections import Mapping, MutableMapping
from typing import Dict, List, Optional, Union
import unittest


def parse_form(environ):
    """Parse CGI form data."""
    form = cgi.FieldStorage(environ=environ)
    return form.getvalue("name")


def check_image(path):
    """Check image type."""
    return imghdr.what(path)


def escape_shell(cmd):
    """Escape shell command."""
    return pipes.quote(cmd)


def encode_file(infile, outfile):
    """UU encode a file."""
    uu.encode(infile, outfile)


def connect_to_host(host, port=23):
    """Connect via telnet."""
    tn = telnetlib.Telnet(host, port)
    return tn


def get_config() -> Dict[str, List[int]]:
    """Uses deprecated typing aliases."""
    return {"values": [1, 2, 3]}


def maybe_value() -> Optional[str]:
    """Uses deprecated Optional."""
    return None


def multi_type() -> Union[str, int]:
    """Uses deprecated Union."""
    return "hello"


class MyTest(unittest.TestCase):
    def test_something(self):
        self.assertEquals(1, 1)
        self.assertNotEquals(1, 2)
