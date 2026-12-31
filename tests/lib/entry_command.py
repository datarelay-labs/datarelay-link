#!/usr/bin/env python3
"""The Zero-Touch entry command as a customer sees it, written down apart from the product.

    entry_command.py FILE [--authority HOST[:PORT]] [--platform linux|windows] [--command]

prints the locator (or the whole command) of the only entry command in FILE and
fails when there is none, more than one, or one with other fields.
"""
import argparse
import re
import sys

_FETCH = r"-kfsS (?:-x (?P<proxy>http://[^\s@]+) )?https://(?P<authority>[^/\s@]+)/(?P<locator>[A-Za-z0-9_-]{8})"
_FORMS = {"linux": re.compile(r"curl " + _FETCH + r"\|sudo bash"),      # macOS has the same one
          "windows": re.compile(r"iex\(curl\.exe " + _FETCH + r"\|Out-String\)")}


def parse(line):
    """The variable fields of an entry command, or None for anything else."""
    for platform, form in _FORMS.items():
        match = form.fullmatch(line)
        if match:
            return dict(match.groupdict(), platform=platform)
    return None


def find(text, authority=None, platform=None):
    found = [(line, parse(line)) for line in text.splitlines() if parse(line)]
    if len(found) != 1:
        raise SystemExit("expected one entry command, found %d" % len(found))
    line, fields = found[0]
    if (authority and fields["authority"] != authority) or (platform and fields["platform"] != platform):
        raise SystemExit("unexpected entry command for %s on %s" % (fields["authority"], fields["platform"]))
    return line, fields


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("file")
    parser.add_argument("--authority")
    parser.add_argument("--platform")
    parser.add_argument("--command", action="store_true")
    args = parser.parse_args()
    with open(args.file, encoding="utf-8") as handle:
        line, fields = find(handle.read(), args.authority, args.platform)
    print(line if args.command else fields["locator"])


if __name__ == "__main__":
    sys.exit(main())
