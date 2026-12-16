# BSD 2-Clause License
#
# Apprise - Push Notification Library.
# Copyright (c) 2026, Chris Caron <lead2gold@gmail.com>
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
# LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

"""Decide which local files may be named as text.

An attachment given as text names a file to read, and so do some URL options
(a ``template=``, ``keyfile=`` or ``subfile=``) and a configuration
``include``.  Before such a file is read, its path is checked against an
allow list and a reject list held by the AppriseAsset.  An attachment object
a program builds itself is its own and is not checked.

For example, with ``allow_path="/srv/apprise"`` and ``reject_path=".git"``:

- ``/srv/apprise/template.json`` is read
- ``/srv/apprise/.git/config`` is refused (a rejected name)
- ``/srv/apprise/../etc/passwd`` is refused (it really sits in /etc)
- ``/etc/passwd`` is refused (not in an allowed folder)
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum
import os
from pathlib import PurePath
import re
from typing import Optional, Union
import unicodedata

from ..common import FilterVerdict
from ..exception import AppriseImproperlyConfigured
from ..logger import logger
from .parse import parse_paths
from .urlfilter import glob_match

# The entry that stands for every path, and the wildcard inside a name
ANY_PATH = "*"

# A whole name of ** stands for any number of folders, even none, as it
# does in most shells: /home/**/apprise matches /home/apprise and
# /home/a/b/apprise.  Inside a name (a**b) it means the same as *.
ANY_DEPTH = "**"

# Three or more * in a row mean nothing a shell agrees on, so such a rule
# is refused
TOO_MANY_WILDCARDS_RE = re.compile(r"\*{3,}")

# A name holding a wildcard (* or ?) is a pattern, not a real folder
WILDCARD_RE = re.compile(r"[*?]")


class PathRuleKind(str, Enum):
    """The kinds of rule an allow or deny list may hold."""

    # The token * (or **): every path; nothing to compile
    ANY = "any"

    # An absolute folder or file, such as /srv/apprise
    FOLDER = "folder"

    # A name looked for anywhere in a path, such as .git (deny list only)
    NAME = "name"


# The rules a program may hand over: one string read by parse_paths() (a
# comma always separates two rules, a space only before a new path such as
# /srv), or a list holding one path per entry
ApprisePathRules = Union[str, Sequence[str]]


def fold(path: str, caseless: bool = False) -> PurePath:
    """Return ``path`` in the form it is compared in.

    - Letters are stored one way, so an accented name always matches itself.
    - Case is ignored where the system ignores it (Windows).
    - ``caseless`` ignores case everywhere.  Reject rules use it, so SECRET
      can't slip past a rule for secret on a disk that treats them as one.
    """
    # normcase() lowers the case and turns / into \ on Windows only, and
    # NFC stores an accented letter as one character instead of two
    path = unicodedata.normalize("NFC", os.path.normcase(path))

    # casefold() is a stronger lower() that also handles letters such as ß
    return PurePath(path.casefold() if caseless else path)


def matches(
    patterns: tuple[str, ...], names: tuple[str, ...], start: int = 0
) -> bool:
    """Return True if the patterns match the names found from ``start`` on.

    The names may go on past the match, since a folder covers everything
    inside it.  The wildcards are the ones AppriseURLFilter uses, plus **:

    - ``**`` as a whole name stands for any number of names, even none.
    - ``*`` stands for any run of characters inside one name, even none,
      so ``apprise*`` matches ``apprise`` and ``apprise00``.
    - ``?`` stands for any one character, so ``key?.pem`` matches
      ``key1.pem``.
    - Everything else, ``[`` included, must match exactly.

    For example, ``("home", "**", "apprise")`` matches the names of
    /home/apprise and /home/a/b/apprise/file.txt.
    """
    # Every place in names the patterns so far can have reached.  Keeping
    # them all at once, rather than trying one after another, keeps the
    # work in step with the number of patterns times the number of names.
    reach = {start}
    for pattern in patterns:
        if pattern == ANY_DEPTH:
            # Any number of names may be passed over from the earliest place
            reach = set(range(min(reach), len(names) + 1))

        else:
            # The next name must match this pattern.  glob_match() takes
            # time in step with the pattern and name lengths; its query mode
            # lets * match nothing and ? match any character, as file name
            # wildcards do.
            reach = {
                index + 1
                for index in reach
                if index < len(names)
                and (
                    glob_match(pattern, names[index], query=True)
                    if WILDCARD_RE.search(pattern)
                    else names[index] == pattern
                )
            }

        if not reach:
            # No way left to match the rest
            return False

    # Every pattern was matched
    return True


class PathCandidate:
    """One local path, in the forms rules compare against."""

    __slots__ = ("caseless", "path", "real")

    def __init__(self, path: str) -> None:
        """Work out where ``path`` really is.

        Raises ValueError when the path holds a character no path can
        contain.
        """
        # Follow every symbolic link and ".." to where the file really is.
        # Callers open this path, so the file checked is the file opened.
        self.path = os.path.realpath(path)

        # The real path in the form the allow rules are compared in
        self.real = fold(self.path)

        # The real path, and the path as written, ignoring case, for the
        # reject rules.  The written path is checked too, so a link named
        # .config that points elsewhere is still refused.
        self.caseless = (
            fold(self.path, caseless=True),
            fold(os.path.abspath(path), caseless=True),
        )

    @property
    def is_stream(self) -> bool:
        """Return True for a Windows file stream (file.txt::$DATA).

        A stream reads a file under a name the rules would not recognise.
        """
        # The drive (C:) or share (\\server\share) is the first part, so
        # the check starts after it
        return os.name == "nt" and any(
            ":" in part for part in self.real.parts[1:]
        )

    @property
    def is_local(self) -> bool:
        """Return True unless the path is a network share or device path.

        ``*`` covers this computer's own drives only.  A share, or a
        ``\\\\?\\`` device path, has to be listed, since one could reach a
        rejected folder under a name the reject list does not use.
        """
        return not self.real.drive.startswith("\\\\")


class FolderRule:
    """An absolute folder or file, such as ``/srv/apprise`` or
    ``/home/*/apprise``; it covers itself and everything inside it."""

    def __init__(self, path: str, reject: bool = False) -> None:
        """Prepare a folder rule; ``reject`` rules ignore case."""
        # The rule split into its drive or root and its names
        parts = PurePath(path).parts

        # Where the first wildcard sits; the drive or root never counts as
        # one.  Only the names before it are followed as links, since a
        # wildcard is not a real folder: /home/*/apprise keeps its
        # */apprise and follows /home if it is a link.
        first = next(
            (i for i, part in enumerate(parts) if WILDCARD_RE.search(part)),
            len(parts),
        )
        first = max(first, 1)

        # Store where the folder really is, so a folder reached through a
        # symbolic link still matches
        self.pattern = fold(
            os.path.join(
                os.path.realpath(os.path.join(*parts[:first])),
                *parts[first:],
            ),
            reject,
        )

    def match(self, candidate: PathCandidate, reject: bool = False) -> bool:
        """Return whether the path sits in (or is) this folder.

        A reject rule checks the real path and the path as written, both
        ignoring case; an allow rule checks the real path only.
        """
        return any(
            # The drive or root must be the same.  The names after it are
            # then compared one by one, so /home/user never covers
            # /home/user2 and /home/* covers /home/jason/x.
            self.pattern.parts[0] == path.parts[0]
            and matches(self.pattern.parts[1:], path.parts, 1)
            for path in (candidate.caseless if reject else (candidate.real,))
        )


class NameRule:
    """A name looked for anywhere in a path, such as ``.git`` or
    ``.config/apprise``.  Only the reject list takes one."""

    def __init__(self, name: PurePath) -> None:
        """Prepare a name rule from its names, already without case."""
        # The name (or names, in order) to look for
        self.pattern = name

    def match(self, candidate: PathCandidate, reject: bool = True) -> bool:
        """Return whether the path holds this name as whole names.

        The parts of /home/user/.git/config are ("/", "home", "user",
        ".git", "config"), so a rule of .git matches at the fourth part.
        """
        return any(
            # Look anywhere after the drive or root
            matches(self.pattern.parts, path.parts, index)
            for path in candidate.caseless
            for index in range(1 if path.anchor else 0, len(path.parts))
        )


class ApprisePathFilter:
    """Match local file paths against parsed allow and deny lists.

    Deny rules take priority.  A path not denied must match an allow rule.

    Each entry in the allow/deny lists can be provided as:
      - An absolute folder or file, such as ``/srv/apprise``.  It covers
        itself and everything inside it, but never ``/srv/apprise00``.
      - The special token ``*``: every path on this computer.  A network
        share (``\\\\server\\share``) has to be listed by name.  In the
        deny list it refuses everything.
      - In the deny list only, a plain name such as ``.git`` or ``.config``:
        it refuses any path passing through a folder or file of that name.

    Wildcards:
      - '*' will match any run of characters inside one name.
      - '?' will match any one character.
      - '**' as a whole name will match any number of folders, even none.

    Symbolic links and ``..`` are followed before checking, so neither can
    be used to step outside an allowed folder.
    """

    def __init__(
        self, allow_list: ApprisePathRules, deny_list: ApprisePathRules
    ) -> None:
        """Parse the allow and deny lists once."""
        # Keep the lists as given, so a copy can change one and keep the other
        self.allow_list = allow_list
        self.deny_list = deny_list

        # Parse once so each check stays small
        self.allow_rules = self.parse_rules(allow_list)
        self.deny_rules = self.parse_rules(deny_list, reject=True)

    @staticmethod
    def parse_rules(
        rules: ApprisePathRules, reject: bool = False
    ) -> tuple[
        tuple[Optional[Union[FolderRule, NameRule]], PathRuleKind], ...
    ]:
        """Parse filter rules into (compiled rule, kind) pairs.

        Tokens are classified as follows:
          - ``PathRuleKind.ANY``: the token ``*`` (or ``**``).
          - ``PathRuleKind.FOLDER``: an absolute path, stored as where it
            really is.
          - ``PathRuleKind.NAME``: anything else, for the deny list
            (``reject``) only.

        A rule that can't be used is skipped with a warning, but only where
        skipping it lets nothing more through.  Raises
        AppriseImproperlyConfigured for a rule that is plainly broken (such
        as a character no path can hold).
        """
        # Each rule is stored as (compiled rule, kind)
        parsed = []

        # A string is split where each path ends, keeping spaces inside a
        # folder name; a list is used as it is, so its entries may even hold
        # commas of their own
        for token in parse_paths(rules):
            if TOO_MANY_WILDCARDS_RE.search(token):
                # *** has no clear meaning; refusing it can't let anything
                # through by mistake, in either list
                raise AppriseImproperlyConfigured(
                    f"Path rules can't hold three or more * in a row: {token}"
                )

            if token in (ANY_PATH, ANY_DEPTH):
                # Every path; nothing to resolve.  In the deny list it
                # refuses everything.
                parsed.append((None, PathRuleKind.ANY))
                continue

            try:
                # Allow a rule such as ~/apprise to name a home folder
                path = os.path.expanduser(token)

                # A reject rule refuses the folder it spells out, so
                # /srv/a/../b refuses /srv/b.  Refusing more is never unsafe.
                path = os.path.normpath(path) if reject else path

                # The rule split into its folder names, ignoring case
                name = fold(path, caseless=True)
                if os.pardir in name.parts:
                    # An allow rule such as ~/../.. could quietly cover far
                    # more than it seems to.  A reject name such as ../x
                    # can never match a real path, so skipping it changes
                    # nothing.
                    logger.warning(
                        "Path rule %r was skipped; name the folder without ..",
                        token,
                    )
                    continue

                if os.path.isabs(path):
                    # An absolute folder or file
                    parsed.append(
                        (FolderRule(path, reject), PathRuleKind.FOLDER)
                    )
                    continue

            except ValueError:
                # The path holds a character no path can contain
                raise AppriseImproperlyConfigured(
                    f"Path rule is not a valid path: {token!r}"
                ) from None

            # Anything else is a name looked for in every path, such as .git
            # or .config/apprise.  Only the reject list takes one.
            if not reject or not name.parts:
                # A relative allowed folder, or a rejected "." that names
                # nothing.  Skipping either lets nothing more through.
                logger.warning(
                    "Path rule %r was skipped; use an absolute folder (or,"
                    " to reject, a name such as .git)",
                    token,
                )
                continue

            if name.anchor:
                # A Windows name such as C:secret or \secret points at a
                # folder on some drive, but which one is unclear.  Skipping
                # it could let that folder through, so stop instead.
                raise AppriseImproperlyConfigured(
                    f"Rejected path is neither absolute nor a name: {token}"
                )

            # A name to look for anywhere in a path
            parsed.append((NameRule(name), PathRuleKind.NAME))

        # A tuple can't be changed by accident once it is shared
        return tuple(parsed)

    def verdict(self, path: Union[str, PathCandidate]) -> FilterVerdict:
        """Return what the lists decide about a path.

        - ``FilterVerdict.ALLOWED``: it may be read.
        - ``FilterVerdict.INVALID``: it holds a character no path can
          contain.
        - ``FilterVerdict.STREAM``: it names a Windows file stream.
        - ``FilterVerdict.DENIED``: a deny rule matches it.
        - ``FilterVerdict.NOT_ALLOWED``: no allow rule matches it.
        """
        try:
            # Follow the path to where the file really is, unless that was
            # already done
            candidate = (
                path
                if isinstance(path, PathCandidate)
                else PathCandidate(path)
            )

        except ValueError:
            # The path holds a character no path can contain
            return FilterVerdict.INVALID

        # A file stream reads a file under a name the rules can't see
        if candidate.is_stream:
            return FilterVerdict.STREAM

        # Check deny rules first; * refuses everything
        for rule, kind in self.deny_rules:
            if kind == PathRuleKind.ANY or rule.match(candidate, reject=True):
                return FilterVerdict.DENIED

        # Then check allow rules; * covers this computer's own drives only
        for rule, kind in self.allow_rules:
            if (
                candidate.is_local
                if kind == PathRuleKind.ANY
                else rule.match(candidate)
            ):
                return FilterVerdict.ALLOWED

        # Nothing on the allow list matched
        return FilterVerdict.NOT_ALLOWED

    def resolve(self, path: str) -> Optional[str]:
        """Return where ``path`` really is, or None if it may not be read.

        Callers open the returned path, so the file checked is the file
        opened: the path is followed once, and that answer is both checked
        and returned.
        """
        try:
            # Follow the path to where the file really is
            candidate = PathCandidate(path)

        except ValueError:
            # The path holds a character no path can contain
            candidate = None

        # Check it against the deny list, then the allow list
        verdict = (
            self.verdict(candidate) if candidate else FilterVerdict.INVALID
        )
        if verdict != FilterVerdict.ALLOWED:
            logger.debug(
                "Local path %r %s",
                path,
                {
                    FilterVerdict.INVALID: "is not a valid path",
                    FilterVerdict.STREAM: "names a file stream",
                    FilterVerdict.DENIED: "is rejected",
                    FilterVerdict.NOT_ALLOWED: "is not in an allowed folder",
                }[verdict],
            )
            return None

        # The path may be read
        return candidate.path
