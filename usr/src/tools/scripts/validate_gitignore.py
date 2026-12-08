#!@TOOLS_PYTHON@ -Es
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

# Copyright 2026 Bill Sommerfeld <sommerfeld@hamachi.org>

"""Evaluate the output of 'git status' to see if the source tree
contains unexpected untracked files after a build.

Ignores editor ~ backups and files outside usr/src.

Exits with a failure status if there are unexpected untracked files.

Reports on modified tracked files but does not report failure.
"""

import subprocess
import sys
from typing import List, Optional


def printable_tag(b: bytes) -> str:
    """Convert git status tag bytes to string."""

    try:
        return b.decode("ascii")

    except UnicodeDecodeError:
        return repr(b)


def printable_path(b: bytes) -> str:
    """Convert pathname bytes to single-line string."""

    try:
        unistr = b.decode("utf-8")

        if not unistr.isprintable():
            return repr(b)
        for c in unistr:
            if c.isspace():
                return repr(unistr)

        return unistr

    except UnicodeDecodeError:
        return repr(b)


def printable_err(b: bytes) -> str:
    """Convert error message text in bytes to string"""

    try:
        return b.decode("utf-8")

    except UnicodeDecodeError:
        return repr(b)


def two_pathname_tag(tag: bytes) -> bool:
    """Returns True if the status tag indicates that this record takes a
    second pathname"""

    rc = b"RC"

    tag1 = tag[0:1]
    tag2 = tag[1:2]

    return (tag1 in rc) or (tag2 in rc)


def main(argv: List[str]) -> int:
    """Run 'git status -z --porcelain=v1' to get an easy-to-parse
    representation of the source tree's state.  -z avoids having to parse
    quoted forms of weird pathnames.  Work with the command output as bytes
    rather than str to simplify UTF-8 issues (directory entry names are
    bytes, not necessarily valid utf-8)."""

    def report_path(tag: bytes, path: bytes, altpath: Optional[bytes] = None
                    ) -> None:

        if untracked == 0 and uncommitted == 0:
            print("Modified files in tree:\n")

        if altpath is None:
            print(f"{printable_tag(tag)} {printable_path(path)}")
        else:
            print(f"{printable_tag(tag)} {printable_path(altpath)} -> "
                  f"{printable_path(path)}")

    if len(argv) > 1:
        sys.stderr.write(f"Usage: {argv[0]}\n")
        return 1

    out = subprocess.run(
        ["git", "status", "-z", "--porcelain=v1"],
        check=False,
        capture_output=True,
    )

    if out.returncode != 0:
        sys.stderr.write(printable_err(out.stderr))
        return 1

    untracked = 0
    uncommitted = 0

    tag = b""
    prev: Optional[bytes] = None

    for entry in out.stdout.split(b"\0"):

        if prev is not None:
            report_path(tag, prev, entry)
            uncommitted += 1
            prev = None
            continue

        if len(entry) < 3:
            continue

        tag = entry[0:2]
        path = entry[3:]

        if two_pathname_tag(tag):
            prev = path
            continue

        if tag == b"??":
            # Skip emacs backup files
            if path.endswith(b"~"):
                continue
            # Skip vim .swp files, which exist when it merely has a file open.
            if path.endswith(b".swp"):
                continue
            if path.startswith(b"usr/src/"):
                report_path(tag, path)
                untracked += 1
        else:
            report_path(tag, path)
            uncommitted += 1

    if uncommitted > 0:
        print(f"\nUncommitted changes: {uncommitted}")

    if untracked > 0:
        print(f"\nTotal untracked files in usr/src: {untracked}\n")
        print("Please 'git add', 'git commit', or adjust .gitignore files")
        print("or remove unneeded files\n")
        return 1

    return 0


if __name__ == "__main__":

    sys.exit(main(sys.argv))
