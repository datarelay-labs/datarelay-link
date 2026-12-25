#!/usr/bin/env python3
"""Verification of an AI Identity by Client Credentials, for the v2.4 wizard.

A display name alone never yields VERIFIED. A secret that was issued here is no
proof that somebody else holds it, so this never issues one.
"""
from __future__ import annotations

import os
import socket
import threading
from typing import Optional

from drlink_control_db import ControlPlaneError
from drlink_control_plane import ControlPlane

DEFAULT_REDIRECT = "http://127.0.0.1:8765/callback"
DEFAULT_RESOURCE = "drlink://ai"


class WizardAuthCancelled(Exception):
    pass


def _mark_verified(plane: ControlPlane, name: str, *, subject: str, grant: str) -> dict:
    principal = plane.get_principal(name)
    if principal is None:
        raise ControlPlaneError("AI Identity '%s' was not found." % name)

    def write():
        # A client secret authenticates only while its status is active: having
        # checked it must not take it out of use.
        status = "active" if grant == "client_credentials" else "verified"
        plane.conn.execute(
            "UPDATE ai_principals SET credential_status = ?, auth_mode = 'oauth', "
            "oauth_subject = ?, enabled = 1, row_version = row_version + 1, updated_at = datetime('now') "
            "WHERE id = ?",
            (status, subject, principal["id"]),
        )
        return {
            "entity": {"type": "ai-identity", "id": principal["id"], "name": name},
            "operation": "verify",
            "after": "VERIFIED via %s" % grant,
        }

    return plane._mutate("set ai-identity %s verify" % name, "verify ai identity", write)


def _client_credentials_failed() -> ControlPlaneError:
    return ControlPlaneError(
        "ERROR:\nOAuth Client Credentials verification failed.\n\n"
        "No trusted AI Identity binding was created.\n\n"
        "No changes were applied."
    )


def verify_client_credentials(
    plane: ControlPlane,
    name: str,
    *,
    io=None,
    client_secret: Optional[str] = None,
    resource: str = DEFAULT_RESOURCE,
    force_fail: Optional[bool] = None,
) -> dict:
    """Automation / Client Credentials path → VERIFIED binding.

    Proof-of-possession only: a pre-provisioned secret must be supplied by the
    external automation client (argument, prompt, or env). Issuing a credential
    is a separate operation and is never performed here as self-proof.
    """
    principal = plane.get_principal(name)
    if principal is None:
        raise ControlPlaneError(
            "ERROR:\nAI Identity '%s' does not exist.\n\nNo changes were applied." % name
        )

    secret = client_secret
    if secret is None and io is not None:
        ask_secret = getattr(io, "ask_secret", io.ask)
        secret = ask_secret("Client secret: ").strip()
    if not secret:
        secret = os.environ.get("DRLINK_OAUTH_CLIENT_SECRET") or ""

    fail = force_fail
    if fail is None:
        fail = str(os.environ.get("DRLINK_OAUTH_FORCE_FAIL") or "").strip().lower() in (
            "1",
            "yes",
            "true",
        )
    if fail or not secret:
        raise _client_credentials_failed()

    token = plane.client_credentials_token(name, secret, resource)
    if not token or not token.get("access_token"):
        raise _client_credentials_failed()

    result = _mark_verified(plane, name, subject=name, grant="client_credentials")
    result["grant"] = "client_credentials"
    result["auth"] = "VERIFIED"
    for k in ("access_token", "refresh_token", "code", "client_secret", "token"):
        result.pop(k, None)
    return result
