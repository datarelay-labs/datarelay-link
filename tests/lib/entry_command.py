#!/usr/bin/env python3
"""The Zero-Touch entry command as a customer sees it, written down apart from the product.

    entry_command.py FILE [--authority HOST[:PORT]] [--platform linux|macos|windows] [--command]

prints the locator (or the whole command) of the only entry command in FILE and
fails when there is none, more than one, or one with other fields.
"""
import argparse
import base64
import hashlib
import re
import sys

DIGEST = "0" * 64
_REFUSAL = "ERROR: this is not the installation script the Server issued. Nothing was run. Create a new command."
_FETCH = (r"(?:-k --pinnedpubkey sha256//(?P<pin>[A-Za-z0-9+/]{43}=) )?-fsS (?:-x (?P<proxy>http://[^\s@]+) )?"
          r"https://(?P<authority>[^/\s@]+)/(?P<locator>[A-Za-z0-9_-]{8})")
_POSIX = re.compile(
    r"sudo bash -c 's=\$\(curl " + _FETCH + r"\);if \[\[ \$\((?P<sum>sha256sum|shasum -a 256) <<<\"\$s\"\) == "
    r"(?P<digest>[0-9a-f]{64})\* \]\];then bash<<<\"\$s\";else echo \"" + re.escape(_REFUSAL) + r"\" >&2;exit 1;fi'")
_WINDOWS = re.compile(
    r"\$s=\(curl\.exe (?P<norevoke>--ssl-no-revoke )?" + _FETCH + r"\)-join\"`n\";if\(-join\(\[Security\.Cryptography\.SHA256\]"
    r"::Create\(\)\.ComputeHash\(\[Text\.Encoding\]::ASCII\.GetBytes\(\$s\)\)\|%\{\$_\.ToString\(\"x2\"\)\}\) -ceq "
    r"\"(?P<digest>[0-9a-f]{64})\"\)\{iex \$s\}else\{throw \"" + re.escape(_REFUSAL) + r"\"\}")


def parse(line):
    """The variable fields of an entry command, or None for anything else."""
    match = _POSIX.fullmatch(line)
    if match:
        fields = match.groupdict()
        fields["platform"] = "linux" if fields.pop("sum") == "sha256sum" else "macos"
        return fields
    match = _WINDOWS.fullmatch(line)
    if match and bool(match.group("norevoke")) != bool(match.group("pin")):
        return dict(match.groupdict(), platform="windows")
    return None


def find(text, authority=None, platform=None):
    found = [(line, parse(line)) for line in text.splitlines() if parse(line)]
    if len(found) != 1:
        raise SystemExit("expected one entry command, found %d" % len(found))
    line, fields = found[0]
    if (authority and fields["authority"] != authority) or (platform and fields["platform"] != platform):
        raise SystemExit("unexpected entry command for %s on %s" % (fields["authority"], fields["platform"]))
    return line, fields


def pin_of(certificate):
    """The pin of a PEM certificate file, computed with openssl instead of the product code."""
    import subprocess
    key = subprocess.run(["openssl", "x509", "-in", certificate, "-noout", "-pubkey"], capture_output=True, check=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=key, capture_output=True, check=True).stdout
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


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
