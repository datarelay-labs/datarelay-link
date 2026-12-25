#!/usr/bin/env python3
"""Reading a ConfigurationBundle: size limit, YAML without repeated keys, file or standard input.

What it says is checked and applied by drlink_v24_bundle.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional

from drlink_control_db import ControlPlaneError


class BundleError(ControlPlaneError):
    """ConfigurationBundle validation/apply failure."""


# A ConfigurationBundle is a hand-written declaration, not a data transfer. The
# bound is enforced where text enters (file, stdin, parser) so an oversized or
# hostile input is refused before it is parsed.
MAX_BUNDLE_BYTES = 1024 * 1024


def bundle_too_large_error() -> BundleError:
    return BundleError(
        "ERROR:\nConfiguration input is too large (limit %d bytes).\n\n"
        "No changes were applied." % MAX_BUNDLE_BYTES
    )


def check_bundle_size(text: str) -> None:
    if len(text.encode("utf-8", "replace")) > MAX_BUNDLE_BYTES:
        raise bundle_too_large_error()


def _yaml():
    """Load PyYAML only when ConfigurationBundle YAML is actually used."""
    try:
        import yaml as _mod
    except ImportError as exc:
        raise BundleError(
            "PyYAML is required for ConfigurationBundle YAML input and export.\n"
            "Install the python3-yaml (or PyYAML) package, then retry."
        ) from exc
    return _mod


def _load_yaml_reject_duplicate_keys(text: str) -> Any:
    """Safe YAML parsing that rejects ambiguous repeated mapping keys.

    Inspect authored mappings before PyYAML flattens merge keys, so an explicit
    override of a YAML merge alias stays compatible. Normal duplicate keys at
    any nesting depth must not silently replace previous configuration intent.
    """
    yaml = _yaml()

    class _UniqueKeySafeLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            seen = set()
            for key_node, _ in node.value:
                # The YAML merge tag is resolved by the underlying SafeLoader.
                # An explicitly authored override of a merged key is valid.
                key = (
                    "<<"
                    if key_node.tag == "tag:yaml.org,2002:merge"
                    else self.construct_object(key_node, deep=deep)
                )
                try:
                    if key in seen:
                        # Do not include PyYAML source marks here: their
                        # rendered snippets may echo submitted credentials.
                        raise yaml.YAMLError(
                            "duplicate YAML mapping key at line %d; "
                            "each key may appear only once"
                            % (key_node.start_mark.line + 1)
                        )
                    seen.add(key)
                except TypeError:
                    raise yaml.YAMLError(
                        "unhashable YAML mapping key at line %d"
                        % (key_node.start_mark.line + 1)
                    ) from None
            return super().construct_mapping(node, deep=deep)

    try:
        return yaml.load(text, Loader=_UniqueKeySafeLoader)
    except RecursionError:
        raise BundleError(
            "ERROR:\nConfiguration input is nested too deeply.\n\n"
            "No changes were applied."
        ) from None


def _public_yaml_error_detail(exc: Exception) -> str:
    """Return a usable error location without echoing any submitted YAML.

    PyYAML exception strings embed source snippets, attacker-chosen YAML tags,
    and alias names. Only our fixed, line-only duplicate-key errors are safe to
    quote; all other exceptions are reduced to type and numeric source marks.
    """
    yaml = _yaml()
    if type(exc) is yaml.YAMLError:
        detail = str(exc)
        if re.fullmatch(
            r"(?:duplicate YAML mapping key at line [1-9][0-9]*; "
            r"each key may appear only once|"
            r"unhashable YAML mapping key at line [1-9][0-9]*)",
            detail,
        ):
            return detail

    label = (
        "Unsupported YAML tag or value"
        if isinstance(exc, yaml.constructor.ConstructorError)
        else "Invalid YAML syntax"
    )
    for mark in (getattr(exc, "context_mark", None), getattr(exc, "problem_mark", None)):
        line = getattr(mark, "line", None)
        column = getattr(mark, "column", None)
        if isinstance(line, int) and line >= 0 and isinstance(column, int) and column >= 0:
            return "%s at line %d, column %d" % (label, line + 1, column + 1)
    return label


def _safe_load_yaml(text: str) -> Any:
    yaml = _yaml()
    try:
        data = _load_yaml_reject_duplicate_keys(text)
    except yaml.YAMLError as exc:
        raise BundleError("Malformed YAML: %s" % _public_yaml_error_detail(exc)) from None
    return data


NOT_UTF8 = "The configuration is not UTF-8 text. Save the file as UTF-8 and try again."


def read_bundle_from_path_or_stdin(source: str, stdin_text: Optional[str] = None) -> tuple[str, str]:
    if source == "-":
        if stdin_text is None:
            import sys

            try:
                stdin_text = sys.stdin.read(MAX_BUNDLE_BYTES + 1)
            except UnicodeDecodeError as exc:
                raise BundleError(NOT_UTF8) from exc
        check_bundle_size(stdin_text)
        return stdin_text, "stdin"
    path = Path(source)
    if not path.is_file():
        raise BundleError("Configuration file not found: %s" % source)
    try:
        if path.stat().st_size > MAX_BUNDLE_BYTES:
            raise bundle_too_large_error()
        return path.read_text(encoding="utf-8-sig"), "file"
    except UnicodeDecodeError as exc:
        raise BundleError(NOT_UTF8) from exc
    except OSError as exc:
        raise BundleError("Configuration file %s cannot be read: %s" % (source, exc.strerror)) from exc
