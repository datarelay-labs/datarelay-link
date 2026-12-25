"""Runs inside frp_mgmt_auth: see __init__."""


def parse_mgmt_timestamp(headers):
    raw = str(
        header_get(headers, HEADER_TIMESTAMP)
        or header_get(headers, 'X-Mgmt-Timestamp')
        or ''
    ).strip()
    if raw == '':
        raise ValueError('missing timestamp')
    return int(raw)


def verify_signed_mgmt_request(
    pub_pem,
    machine_id,
    headers,
    body,
    *,
    op,
    method=None,
    path=None,
    now=None,
    max_skew=MGMT_MAX_CLOCK_SKEW,
):
    """Verify timestamp, nonce syntax, operation binding, body hash, and ECDSA signature.

    Does not look up enrollment status or consume the nonce store.
    Returns (error_message_or_None, ts, nonce).
    """
    try:
        ts = parse_mgmt_timestamp(headers)
    except Exception:
        return 'invalid timestamp', None, None
    nonce = str(header_get(headers, HEADER_NONCE) or '').strip().lower()
    signature = str(header_get(headers, HEADER_SIGNATURE) or '').strip()
    if not signature:
        return 'missing signature', None, None
    if now is None:
        now = int(time.time())
    if abs(int(now) - ts) > int(max_skew):
        return 'request timestamp outside allowed window', None, None
    if not MGMT_NONCE_RE.fullmatch(nonce or ''):
        return 'invalid nonce', None, None
    message = signed_message(
        machine_id, body, ts, nonce, op=op, method=method, path=path
    )
    try:
        ok = verify_signature(pub_pem, message, signature)
    except ValueError as exc:
        return str(exc), None, None
    if not ok:
        return 'invalid signature', None, None
    return None, ts, nonce
