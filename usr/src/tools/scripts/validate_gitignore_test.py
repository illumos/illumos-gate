#
# This file and its contents are supplied under the terms of the
# Common Development and Distribution License ("CDDL"), version 1.0.
# You may only use this file in accordance with the terms of version
# 1.0 of the CDDL.
#
# A full copy of the text of the CDDL should have accompanied this
# source.  A copy of the CDDL is also available via the Internet at
# http://www.illumos.org/license/CDDL.
#

#
# Copyright 2026 Bill Sommerfeld <sommerfeld@hamachi.org>
#

#
# Unit test for onbld comment checker
#
# To run this as a simple unit test:
#     python3 validate_gitignoretest.py
#
# To use this to measure coverage:
#     coverage3 run --branch validate_gitignore_test.py
#     coverage3 run -a --branch validate_gitignore.py dummy
#     coverage3 report -m --include validate_gitignore.py

"""Unit test for validate_gitignore tool"""

from contextlib import redirect_stdout, redirect_stderr
import io
import unittest
from unittest import mock

import validate_gitignore

from validate_gitignore import printable_tag, printable_path, printable_err


class TestPrintable(unittest.TestCase):
    """Test bytes->str converters"""

    def test_tag(self) -> None:
        """test tag conversion, including non-ascii noise"""
        # expected values
        self.assertEqual("??", printable_tag(b"??"))
        self.assertEqual(" M", printable_tag(b" M"))
        self.assertEqual("M ", printable_tag(b"M "))

        # brokenness
        self.assertEqual("b'\\xde\\xad'", printable_tag(b"\xde\xad"))

    def test_path(self) -> None:
        """test pathname conversion, including non-unicode noise"""
        self.assertEqual("abc", printable_path(b"abc"))
        self.assertEqual("'a c'", printable_path(b"a c"))
        self.assertEqual("b'a\\nc'", printable_path(b"a\nc"))
        self.assertEqual("'a c'", printable_path(b"a c"))
        self.assertEqual("b'\\xde\\xad\\xbe\\xef'", printable_path(b"\xde\xad\xbe\xef"))

    def test_err(self) -> None:
        """test error-message conversion, including non-unicode noise"""

        self.assertEqual("abc", printable_err(b"abc"))
        self.assertEqual("b'\\xde\\xad\\xbe\\xef'", printable_err(b"\xde\xad\xbe\xef"))


def mock_result(rc: int, stdout: bytes, stderr: bytes) -> mock.Mock:
    """mock return from subprocess.run"""
    run_result = mock.MagicMock()
    run_result.returncode = rc
    run_result.stdout = stdout
    run_result.stderr = stderr
    return run_result


GOOD_STATUS = mock_result(
    rc=0,
    stderr=b"",
    stdout=(b"M  one\0 M two\0?? untracked\0?? usr/src/Makefile.~1~\0?? usr/src/.Makefile.swp\0"),
)

GOOD_OUT = """Modified files in tree:

M  one
 M two

Uncommitted changes: 2
"""

BAD_STATUS = mock_result(
    0, (b"?? usr/src/Makefile.~1~\0" b"?? usr/src/cmd/efibootmgr/efibootmgr\0"), b""
)
BAD_OUT = """Modified files in tree:

?? usr/src/cmd/efibootmgr/efibootmgr

Total untracked files in usr/src: 1

Please 'git add', 'git commit', or adjust .gitignore files
or remove unneeded files

"""

UGLY_STATUS = mock_result(1, b"", b"fatal: not a git repository ...\n")

UGLY_ERR = """fatal: not a git repository ...
"""


RENAME_STATUS = mock_result(
    0, (b"R  usr/src/bob\0?? usr/src/not-an-untracked-file\0"
        b" R usr/src/bob\0?? usr/src/second-not-untracked-file\0"
        b"C  usr/src/bob\0?? usr/src/third-not-untracked-file\0"
        b" C usr/src/bob\0?? usr/src/fourth-not-untracked-file\0"
        ),
    b"")

RENAME_OUT = """Modified files in tree:

R  '?? usr/src/not-an-untracked-file' -> usr/src/bob
 R '?? usr/src/second-not-untracked-file' -> usr/src/bob
C  '?? usr/src/third-not-untracked-file' -> usr/src/bob
 C '?? usr/src/fourth-not-untracked-file' -> usr/src/bob

Uncommitted changes: 4
"""

class TestValidate(unittest.TestCase):
    """Test main program with mocked up git status output"""

    @mock.patch("validate_gitignore.subprocess")
    def test_validate_good(self, mock_proc: mock.Mock) -> None:
        """Verify we return a zero exit status if there are
        only modified files under usr/src"""

        mock_proc.run.return_value = GOOD_STATUS

        with redirect_stdout(io.StringIO()) as out:
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(0, validate_gitignore.main([]))
                self.assertEqual(err.getvalue(), "")
                self.assertEqual(out.getvalue(), GOOD_OUT)

    @mock.patch("validate_gitignore.subprocess")
    def test_validate_bad(self, mock_proc: mock.Mock) -> None:
        """Verify we return a failing exit status if there are
        unexpected files under usr/src"""

        mock_proc.run.return_value = BAD_STATUS

        with redirect_stdout(io.StringIO()) as out:
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(1, validate_gitignore.main([]))
                self.assertEqual(err.getvalue(), "")
                self.assertEqual(out.getvalue(), BAD_OUT)

    @mock.patch("validate_gitignore.subprocess")
    def test_validate_ugly(self, mock_proc: mock.Mock) -> None:
        """Verify we cleanly handle a git status error"""

        mock_proc.run.return_value = UGLY_STATUS

        with redirect_stdout(io.StringIO()) as out:
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(1, validate_gitignore.main([]))
                self.assertEqual(err.getvalue(), UGLY_ERR)
                self.assertEqual(out.getvalue(), "")

    @mock.patch("validate_gitignore.subprocess")
    def test_validate_rename(self, mock_proc: mock.Mock) -> None:
        """Check handling of two-pathname status output from rename and copy"""

        mock_proc.run.return_value = RENAME_STATUS

        with redirect_stdout(io.StringIO()) as out:
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(0, validate_gitignore.main([]))
                self.assertEqual(err.getvalue(), "")
                self.assertEqual(out.getvalue(), RENAME_OUT)

    @mock.patch("validate_gitignore.subprocess")
    def test_validate_empty(self, mock_proc: mock.Mock) -> None:
        """Verify we return a zero exit status if there are
        no modified or unexpected files under usr/src"""

        mock_proc.run.return_value = mock_result(0, b"", b"")

        with redirect_stdout(io.StringIO()) as out:
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(0, validate_gitignore.main([]))
                self.assertEqual(err.getvalue(), "")
                self.assertEqual(out.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
