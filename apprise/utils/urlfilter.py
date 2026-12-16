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

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum
from functools import partial
import ipaddress
import re
import socket
from typing import Any, Optional, Union
from urllib.parse import unquote, urlsplit

from ..common import FilterVerdict
from ..exception import AppriseImproperlyConfigured
from .http import HTTPPolicy, is_public_ip_address
from .parse import parse_url

# A reserved deny-list token; see the "internal" entry in the
# AppriseURLFilter class docstring below for what it does.
INTERNAL_TOKEN = "internal"


class URLRuleKind(str, Enum):
    """The kinds of rule an allow or deny list may hold."""

    # The reserved "internal" token; looked up when a URL is checked
    INTERNAL = "internal"

    # A rule with a scheme or a path, such as https://example.com/files
    URL = "url"

    # A host, with an optional port, such as *.example.com:8080
    HOST = "host"


# The bounded resolver used to look up hosts for the "internal" rule
HTTP_RESOLVER = HTTPPolicy()

# Keep patterns reasonably sized even though matching is bounded
MAX_WILDCARDS_PER_RULE = 8

# The longest host (with its port) we will try to match
MAX_HOST_LENGTH = 255

# The longest URL we will try to match; it leaves room for a normal
# hostname, path, and query string
MAX_URL_LENGTH = 4096

# Finds a % that is not followed by two hex digits (a malformed escape)
INVALID_PERCENT_ESCAPE = re.compile(r"%(?![0-9a-f]{2})", re.IGNORECASE)

# Finds a %XX escape still left after decoding (an escape that was
# encoded twice)
ENCODED_PERCENT_ESCAPE = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)

# Text that may be an IPv4 address written in a legacy form, such as
# 2130706433 or 0x7f.1; it always starts with a digit
LEGACY_IPV4 = re.compile(r"^[0-9][0-9a-fx.]*$", re.IGNORECASE)

# The rules a program may hand over: one string separated by commas or
# whitespace, or a list holding one rule per entry
AppriseURLRules = Union[str, Sequence[str]]

# The port a web address uses when it does not write one.  Only the reject
# rules use it, so a rule naming port 443 also covers https://host/.
DEFAULT_PORTS = {"http": "80", "https": "443"}


def resolve_addresses(
    host: str,
) -> Optional[list[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]]:
    """Resolve a host into IP objects using Apprise's bounded resolver.

    Failures return ``None`` so callers can deny an unclassified target.
    """
    # A literal IP (optionally bracketed, e.g. "[::1]") needs no lookup.
    literal = (
        host[1:-1] if host.startswith("[") and host.endswith("]") else host
    )
    try:
        # Return the address as-is when the host is already an IP
        return [ipaddress.ip_address(literal)]

    except ValueError:
        # Not a literal address; fall through to DNS resolution below.
        pass

    try:
        # Look the hostname up
        results = HTTP_RESOLVER.resolve(literal, None)
    except Exception:
        # DNS resolution failed.
        return None

    # One hostname can legitimately have several IPv4 and IPv6 answers.
    addresses = []
    for _family, _type, _proto, _canonname, sockaddr in results:
        try:
            # The address is the first entry of each answer
            addresses.append(ipaddress.ip_address(sockaddr[0]))

        except ValueError:
            # Unexpected address shape; skip rather than fail closed on
            # the whole lookup over one bad record.
            continue

    # No usable answers counts as a failed lookup
    return addresses or None


def decode_url_component(value: str) -> str:
    """Decode one URL component or reject ambiguous input."""
    # A % that does not start a valid escape can not be decoded safely
    if INVALID_PERCENT_ESCAPE.search(value):
        raise ValueError("malformed percent escape")

    # Decode the %XX escapes; invalid UTF-8 raises here
    decoded = unquote(value, encoding="utf-8", errors="strict")

    # A remaining escape would require another decode with server-specific
    # behavior, so fail closed rather than risk inconsistent authorization.
    if ENCODED_PERCENT_ESCAPE.search(decoded):
        raise ValueError("nested percent escape")

    # Control characters (including NUL) are never part of a real URL
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in decoded):
        raise ValueError("control character in URL")

    # The component is safe to compare
    return decoded


def canonicalize_path(path: str) -> str:
    """Decode and collapse URL path separators and dot segments."""
    # Treat a backslash the same as a forward slash
    decoded = decode_url_component(path).replace("\\", "/")

    # Remember the path's shape before it is split apart
    trailing_slash = decoded.endswith(("/", "/.", "/.."))
    absolute = decoded.startswith("/")

    # The path segments that remain once dot segments are applied
    segments = []

    for segment in decoded.split("/"):
        # Empty segments and "." do not change the path
        if not segment or segment == ".":
            continue

        # ".." steps back up one level, but never above the root
        if segment == "..":
            if segments:
                segments.pop()
            continue

        # Keep everything else
        segments.append(segment)

    # Put the path back together
    canonical = ("/" if absolute else "") + "/".join(segments)

    # Restore a trailing slash the original path had
    if trailing_slash and canonical not in ("", "/"):
        canonical += "/"

    # Paths are compared without regard to case
    return canonical.lower()


def glob_match(
    pattern: str,
    value: str,
    host: bool = False,
    prefix: bool = False,
    query: bool = False,
) -> bool:
    """Match ``*`` and ``?`` in predictable O(pattern x value) time."""
    # previous[i] is True when the pattern so far matches the first i
    # characters of the value; an empty pattern matches an empty value
    previous = [False] * (len(value) + 1)
    previous[0] = True

    # Work through the pattern one character at a time
    for token in pattern:
        # The matches after adding this pattern character
        current = [False] * (len(value) + 1)

        if token == "*":
            # Host and query stars may be empty; path stars stay in one
            # segment
            current[0] = previous[0] if host or query else False
            for index, char in enumerate(value, 1):
                if host or query:
                    # A star here may cover any character
                    current[index] = previous[index] or current[index - 1]

                elif char != "/":
                    # A path star never crosses a slash
                    current[index] = previous[index - 1] or current[index - 1]

        elif token == "?":
            for index, char in enumerate(value, 1):
                # A host "?" is one letter, digit, dash or underscore; a
                # path "?" is any character but a slash
                valid = (
                    char.isascii() and (char.isalnum() or char in "-_")
                    if host
                    else query or char != "/"
                )
                current[index] = previous[index - 1] and valid

        else:
            for index, char in enumerate(value, 1):
                # Any other pattern character must match exactly
                current[index] = previous[index - 1] and token == char

        # Move on to the next pattern character
        previous = current

    # The whole value matched
    if previous[-1]:
        return True

    # URL paths may match descendants, but only across a slash boundary.
    return prefix and any(
        matched and value[index] == "/"
        for index, matched in enumerate(previous[:-1])
    )


def split_authority(authority: str) -> tuple[str, Optional[str]]:
    """Split ``host:port``; the port is ``None`` when none is written."""
    # Split at the last colon, which is where a port starts
    host, separator, port = authority.rpartition(":")
    if not separator or (":" in host and not host.endswith("]")):
        # No port, or an IPv6 address without one
        host, port = authority, None

    # Drop a fully-qualified hostname's optional trailing dot
    return host.rstrip("."), port


def join_authority(host: str, port: Optional[str]) -> str:
    """Put a host and an optional port back together as ``host:port``."""
    # A missing port leaves the host on its own
    return host if port is None else f"{host}:{port}"


def normalize_host(host: str) -> str:
    """Write an IP address host the standard way, or return it unchanged.

    This stops another spelling of an address, such as ``2130706433`` for
    ``127.0.0.1``, from slipping past a rule.
    """
    # A bracketed IPv6 address is compared without its brackets
    literal = (
        host[1:-1] if host.startswith("[") and host.endswith("]") else host
    )

    try:
        # A standard IPv4 or IPv6 address
        address = ipaddress.ip_address(literal)

    except ValueError:
        # Anything that can not be a legacy IPv4 address is a hostname
        if not LEGACY_IPV4.match(literal):
            return host

        try:
            # inet_aton() reads the same legacy forms the system resolver
            # does, such as 0x7f000001 and 017700000001
            address = ipaddress.IPv4Address(socket.inet_aton(literal))

        except OSError:
            # Only looks like a number; treat it as a hostname
            return host

    # An IPv4 address wrapped in IPv6 is judged as the IPv4 address
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped

    # IPv6 addresses keep their brackets, as they are written in a URL
    return f"[{address}]" if address.version == 6 else str(address)


class URLCandidate:
    """One web address, split into the parts rules compare against."""

    __slots__ = ("host", "path", "port", "query", "scheme")

    def __init__(
        self,
        scheme: str,
        host: str,
        port: Optional[str],
        path: str,
        query: str,
    ) -> None:
        """Store the address parts, already in the form rules expect."""
        # The scheme, such as http or https
        self.scheme = scheme

        # The host, and the port written in the address (None when unset)
        self.host = host
        self.port = port

        # The decoded, lower-cased path and query string
        self.path = path
        self.query = query

    @property
    def authority(self) -> str:
        """Return ``host:port`` exactly as the address wrote it."""
        # A port left out stays left out
        return join_authority(self.host, self.port)

    @property
    def effective_port(self) -> Optional[str]:
        """Return the port the request really uses, written or not."""
        # An unwritten port is the scheme's default one
        return self.port or DEFAULT_PORTS.get(self.scheme)


class HostRule:
    """A host glob such as ``example.com`` or ``*.example.com:8080``."""

    def __init__(self, pattern: str) -> None:
        """Prepare a host rule, with an optional port."""
        # The host and port the rule names; the port is None when unset
        self.host, self.port = split_authority(pattern)

        # The rule as compared, without a trailing dot
        self.pattern = join_authority(self.host, self.port)

    def match(self, candidate: URLCandidate, reject: bool = False) -> bool:
        """Return whether the address's host and port match this rule.

        A reject rule naming no port covers every port.
        """
        if not reject:
            # An allow rule matches the host and port exactly as written
            value = candidate.authority

        elif self.port is None:
            # A reject rule naming no port covers every port
            value = candidate.host

        else:
            # A reject rule naming a port also covers that port when the
            # address leaves it unwritten
            value = join_authority(candidate.host, candidate.effective_port)

        # Compare the host (and port) against the pattern
        return glob_match(self.pattern, value, host=True)


class URLRule:
    """Match a URL rule by scheme, host, port, path and query."""

    def __init__(self, token: str, implicit: bool = False) -> None:
        """Prepare a URL rule; ``implicit`` means no scheme was written."""
        # Split the rule into its URL parts
        parsed = urlsplit(token)

        # A rule written without a scheme matches both http and https
        self.schemes = ("http", "https") if implicit else (parsed.scheme,)

        # Only a rule that names a query string checks the query
        self.has_query = "?" in token.split("#", 1)[0]

        try:
            # Store the path and query in the form they are compared in
            self.path = canonicalize_path(parsed.path)
            self.query = decode_url_component(parsed.query).lower()

        except (UnicodeError, ValueError) as exc:
            # A rule that can not be read safely stops configuration
            raise AppriseImproperlyConfigured(
                f"URL filter rule cannot be normalized safely: {token}"
            ) from exc

        # The host and port the rule names; the port is None when unset
        self.host, self.port = split_authority(parsed.netloc)

    def match(self, candidate: URLCandidate, reject: bool = False) -> bool:
        """Return whether the address matches this rule.

        A reject rule naming no port covers every port.
        """
        # The scheme must be one the rule allows
        if candidate.scheme not in self.schemes:
            return False

        # An allow rule needs the port exactly as written.  A reject rule
        # naming no port covers every port, and one naming a port also
        # covers that port when the address leaves it unwritten.
        port_matches = (
            (self.port is None or self.port == candidate.effective_port)
            if reject
            else self.port == candidate.port
        )

        # The port must match and the host must match the pattern
        if not port_matches or not glob_match(
            self.host,
            candidate.host,
            host=True,
        ):
            return False

        if self.path in ("", "/"):
            # A rule without a path matches every path
            path_matches = True

        elif self.path.endswith("/"):
            # A trailing slash means the path itself and all descendants.
            prefix = self.path.rstrip("/")
            path_matches = glob_match(
                prefix,
                candidate.path.rstrip("/"),
                prefix=True,
            )

        elif self.path.endswith("*"):
            # A trailing star accepts the path with an optional final slash.
            path_matches = glob_match(
                self.path,
                candidate.path.rstrip("/"),
            )

        else:
            # Other paths match exactly or at a directory boundary.
            path_matches = glob_match(
                self.path,
                candidate.path,
                prefix=True,
            )

        # The path did not match
        if not path_matches:
            return False

        # A rule without a query continues to accept any candidate query.
        return not self.has_query or glob_match(
            self.query,
            candidate.query,
            query=True,
        )


class AppriseURLFilter:
    """Match attachment URLs against parsed allow and deny lists.

    Deny rules take priority. A URL not denied must match an allow rule.

    Each entry in the allow/deny lists can be provided as:
      - A full URL (with http:// or https://)
      - A URL without a scheme (e.g. "localhost/resources")
      - A plain hostname or IP
      - The special token "internal" (see INTERNAL_TOKEN below)

    Wildcards:
      - '*' will match any sequence of characters.
      - '?' will match a single alphanumeric/dash/underscore character.

    URL paths also match their descendants at a directory boundary.  A deny
    rule that names no port covers every port.
    """

    def __init__(
        self, allow_list: AppriseURLRules, deny_list: AppriseURLRules
    ) -> None:
        """Parse the allow and deny lists once."""
        # Keep the lists as given, so a copy can change one and keep the other
        self.allow_list = allow_list
        self.deny_list = deny_list

        # Parse once so request-time checks remain small and predictable.
        self.allow_rules = self.parse_rules(allow_list)
        self.deny_rules = self.parse_rules(deny_list)

        # True when "internal" is one of the deny rules; it is checked for
        # every address a download resolves to, so it is worked out once
        self.blocks_internal = any(
            kind == URLRuleKind.INTERNAL for _pattern, kind in self.deny_rules
        )

        # Download rules for HTTPPolicySession: the URL and every address it
        # resolves to are checked against these same lists.  The URL check
        # skips the "internal" lookup, since the address check applies it to
        # every address the download connects to.  Methods and partial() are
        # used rather than lambdas so an asset holding this can be pickled.
        self.policy = HTTPPolicy(
            url_filter=partial(self.is_allowed, resolve=False),
            address_filter=self.is_address_allowed,
        )

    def parse_rules(
        self, rules: AppriseURLRules
    ) -> tuple[tuple[Any, URLRuleKind], ...]:
        """Parse comma- or whitespace-separated filter rules, or a list.

        Tokens are classified as follows:
          - The reserved "internal" token (resolve + IP-class check).
          - URL tokens with a scheme or path.
          - Host-based tokens: those that do not contain a "/".
        """
        # A string is separated by commas or whitespace; a list already
        # holds one rule per entry.  Rules are compared in lower case.
        tokens = (
            re.split(r"[\s,]+", rules.strip().lower())
            if isinstance(rules, str)
            else [rule.strip().lower() for rule in rules]
        )

        # Each rule is stored as (compiled rule, kind)
        rules = []
        for token in tokens:
            # Skip the empty pieces left by extra separators
            if not token:
                continue

            if token == INTERNAL_TOKEN:
                # Resolved/classified at match time; nothing to compile.
                rules.append((None, URLRuleKind.INTERNAL))
                continue

            if token.count("*") > MAX_WILDCARDS_PER_RULE:
                # Invalid administrator policy should stop startup clearly.
                raise AppriseImproperlyConfigured(
                    "URL filter rules may contain at most"
                    f" {MAX_WILDCARDS_PER_RULE} wildcards: {token}"
                )

            if token.startswith(("http://", "https://")):
                # Explicit URL tokens retain their selected scheme.
                rules.append((URLRule(token), URLRuleKind.URL))

            elif "/" in token:
                # Implicit URL tokens match HTTP and HTTPS.
                rules.append(
                    (
                        URLRule("http://" + token, implicit=True),
                        URLRuleKind.URL,
                    )
                )

            else:
                # A hostname, with an optional port
                rules.append((HostRule(token), URLRuleKind.HOST))

        # A tuple can't be changed by accident once it is shared
        return tuple(rules)

    def internal_target(self, host: str) -> Optional[FilterVerdict]:
        """Return why a host counts as internal, or ``None`` when it is public.

        - ``FilterVerdict.UNRESOLVED``: it has no address, so it is refused
          to be safe.
        - ``FilterVerdict.INTERNAL``: one of its addresses is on the local
          network.
        """
        # Look up every address the host has
        addresses = resolve_addresses(host)

        # A host with no address can not be shown to be public
        if not addresses:
            return FilterVerdict.UNRESOLVED

        # One private address is enough to refuse the host
        return (
            FilterVerdict.INTERNAL
            if not all(is_public_ip_address(addr) for addr in addresses)
            else None
        )

    def is_address_allowed(self, address: str) -> bool:
        """Apply the configured internal-address policy to one DNS answer."""
        # Every address is allowed unless "internal" is denied
        if not self.blocks_internal:
            return True

        # Only public addresses are allowed
        return is_public_ip_address(address)

    def is_allowed(self, url: Any, resolve: bool = True) -> bool:
        """Check a URL against the deny list first, then the allow list."""
        return self.verdict(url, resolve=resolve) == FilterVerdict.ALLOWED

    def verdict(self, url: Any, resolve: bool = True) -> FilterVerdict:
        """Return what the lists decide about a URL.

        - ``FilterVerdict.ALLOWED``: it may be used.
        - ``FilterVerdict.INVALID``: it cannot be read as a web address.
        - ``FilterVerdict.INTERNAL``: the deny list holds ``internal`` and
          the host is on the local network (only looked up when ``resolve``
          is set).
        - ``FilterVerdict.UNRESOLVED``: the same, but the host has no
          address at all.
        - ``FilterVerdict.DENIED``: a deny rule matches it.
        - ``FilterVerdict.NOT_ALLOWED``: no allow rule matches it.
        """
        # Reject invalid or unusually long values before parsing or matching.
        if not isinstance(url, str) or len(url) > MAX_URL_LENGTH:
            return FilterVerdict.INVALID

        try:
            # Read the host and port the way Apprise does
            parsed = parse_url(url, strict_port=True, simple=True)

            # Split the URL the way the download library does, and put its
            # path and query in the form rules compare them in
            raw_url = urlsplit(url)
            path = canonicalize_path(raw_url.path)
            query = decode_url_component(raw_url.query).lower()

            # The host and port the download library would connect to
            raw_host = raw_url.hostname
            raw_port = raw_url.port

        except (UnicodeError, ValueError):
            # Treat malformed URLs that raise, such as broken IPv6, as denied.
            return FilterVerdict.INVALID

        # The URL could not be parsed at all
        if not parsed:
            return FilterVerdict.INVALID

        # A parsed result with no usable host can't be matched against
        # anything meaningfully -- treat it as blocked rather than let an
        # empty/None host reach string formatting or DNS resolution below.
        host = parsed.get("host")
        if not host:
            return FilterVerdict.INVALID

        # includes port if present
        port = parsed.get("port")
        netloc = f"{host}:{port}" if port is not None else host

        # Reject an unusually long host before matching it
        if len(netloc) > MAX_HOST_LENGTH:
            return FilterVerdict.INVALID

        # Compare the host in lower case, without a trailing dot
        host = host.lower().rstrip(".")

        # An address such as http://a@b@example.com/ is read differently
        # by different parsers.  Refuse it rather than check one host and
        # connect to another.
        if raw_host is not None and (
            raw_host.rstrip(".") != host.strip("[]") or raw_port != port
        ):
            return FilterVerdict.INVALID

        # The parts every rule compares against
        candidate = URLCandidate(
            scheme=raw_url.scheme,
            host=normalize_host(host),
            port=None if port is None else str(port),
            path=path,
            query=query,
        )

        # Check deny rules first.
        for pattern, kind in self.deny_rules:
            if kind == URLRuleKind.INTERNAL:
                # Only looked up when asked, as it needs a DNS lookup.
                internal = self.internal_target(host) if resolve else None
                if internal is not None:
                    return internal

            elif pattern.match(candidate, reject=True):
                # A host or URL rule refuses the address
                return FilterVerdict.DENIED

        # Then check allow rules. "internal" has no meaning as a positive
        # match (there's nothing bounded to allow), so it's ignored here.
        for pattern, kind in self.allow_rules:
            if kind != URLRuleKind.INTERNAL and pattern.match(candidate):
                # A host or URL rule allows the address
                return FilterVerdict.ALLOWED

        # Nothing on the allow list matched
        return FilterVerdict.NOT_ALLOWED
