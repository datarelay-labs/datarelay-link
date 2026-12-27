"""Runs inside drlink_control_plane, as methods of ControlPlane: see __init__."""


# --- object groups ----------------------------------------------------
def set_object_group(self, name: str, description: Optional[str] = None) -> dict:
    name = _validate_name(name, "Object Group name")

    def write():
        existing = self.get_object_group(name)
        now = utc_now_iso()
        if existing:
            if description is not None:
                self.conn.execute(
                    "UPDATE object_groups SET description = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                    (description, now, existing["id"]),
                )
            return {"entity": {"type": "object-group", "id": existing["id"], "name": name}, "operation": "update"}
        if self.get_object(name):
            raise ControlPlaneError(
                "ERROR:\nPublic name '%s' is already used by a Network Object.\n\n"
                "Network Object and Network Group names must be unique across that "
                "selector namespace.\n\n"
                "No changes were applied." % name
            )
        gid = _new_id("ogp")
        self.conn.execute(
            "INSERT INTO object_groups(id, name, description, row_version, created_at, updated_at) "
            "VALUES (?, ?, ?, 1, ?, ?)",
            (gid, name, description or "", now, now),
        )
        return {"entity": {"type": "object-group", "id": gid, "name": name}, "operation": "create"}

    return self._mutate("set object-group %s" % name, "create object group", write)


def _group_cycle_path(self, start_id: str, adding_member_id: str) -> Optional[list[str]]:
    names = {}
    for row in self.conn.execute("SELECT id, name FROM object_groups"):
        names[row["id"]] = row["name"]
    graph = {gid: [] for gid in names}
    for mem in self.conn.execute(
        "SELECT group_id, member_id FROM object_group_members WHERE member_kind = 'group'"
    ):
        graph.setdefault(mem["group_id"], []).append(mem["member_id"])
    graph.setdefault(start_id, []).append(adding_member_id)

    def dfs(node, stack):
        if node in stack:
            cycle = stack[stack.index(node) :] + [node]
            return [names.get(i, i) for i in cycle]
        stack.append(node)
        for nxt in graph.get(node, []):
            found = dfs(nxt, stack)
            if found:
                return found
        stack.pop()
        return None

    return dfs(start_id, [])


def set_object_group_member(self, group_name: str, member: str) -> dict:
    grp = self.get_object_group(group_name)
    if grp is None:
        self.set_object_group(group_name)
        grp = self.get_object_group(group_name)
    kind, ref = self.resolve_ref(member)
    if kind == "group" and ref["id"] == grp["id"]:
        raise ControlPlaneError(
            "Object Group cycle detected.\n\n%s → %s\n\nNo changes were applied."
            % (group_name, member)
        )
    if kind == "group":
        cycle = self._group_cycle_path(grp["id"], ref["id"])
        if cycle:
            raise ControlPlaneError(
                "Object Group cycle detected.\n\n%s\n\nNo changes were applied."
                % " → ".join(cycle)
            )

    def write():
        self.conn.execute(
            "INSERT OR IGNORE INTO object_group_members(group_id, member_kind, member_id) VALUES (?, ?, ?)",
            (grp["id"], kind, ref["id"]),
        )
        self.conn.execute(
            "UPDATE object_groups SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (utc_now_iso(), grp["id"]),
        )
        return {"entity": {"type": "object-group", "id": grp["id"], "name": grp["name"]}, "operation": "add-member", "after": member}

    return self._mutate("set object-group %s member %s" % (group_name, member), "add group member", write)


def set_endpoint_addresses(self, endpoint: str, addresses: list[dict]) -> dict:
    obj = self.require_object(endpoint)
    if obj["type"] != "managed_endpoint":
        raise ControlPlaneError("Not a Managed Host: %s" % endpoint)

    def write():
        self._replace_addresses(obj["id"], addresses, utc_now_iso())
        self.conn.execute(
            "UPDATE objects SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (utc_now_iso(), obj["id"]),
        )
        return {"entity": {"type": "managed-endpoint", "id": obj["id"], "name": obj["name"]}, "operation": "addresses"}

    return self._mutate("set endpoint addresses %s" % endpoint, "update address inventory", write)


def set_client_label(self, selector: str, label: str) -> dict:
    client = self.require_client(selector)

    def write():
        self.conn.execute(
            "UPDATE clients SET label = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (label, utc_now_iso(), client["id"]),
        )
        ep = self.conn.execute(
            "SELECT o.id FROM objects o JOIN managed_endpoints e ON e.object_id = o.id WHERE e.client_id = ?",
            (client["id"],),
        ).fetchone()
        if ep and label and NAME_RE.fullmatch(label) and not self.get_object(label):
            self.conn.execute(
                "UPDATE objects SET name = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (label, utc_now_iso(), ep["id"]),
            )
        return {"entity": {"type": "client", "id": client["id"]}, "operation": "label"}

    return self._mutate("set client %s label" % selector, "set label", write)


def unset_client_group_member(self, group: str, client_sel: str) -> dict:
    grp = self.conn.execute(
        "SELECT * FROM client_groups WHERE name = ? COLLATE NOCASE", (group,)
    ).fetchone()
    if grp is None:
        raise ControlPlaneError("Client Group not found: %s" % group)
    client = self.require_client(client_sel)

    def write():
        self.conn.execute(
            "DELETE FROM client_group_members WHERE group_id = ? AND client_id = ?",
            (grp["id"], client["id"]),
        )
        return {"entity": {"type": "client-group", "id": grp["id"]}, "operation": "remove-member"}

    return self._mutate("unset client-group member", "remove client group member", write)


def set_rule_destination(self, plane: str, name: str, token: str) -> dict:
    self.set_rule(plane, name)
    return self._assign_rule_ref(plane, name, "destination", token)


def set_rule_service(self, plane: str, name: str, protocol: str, port: int) -> dict:
    self.set_rule(plane, name)
    rule = self._require_rule(plane, name)
    proto = str(protocol or "").strip().lower()
    if proto in ("https",):
        proto = "tcp"
        port = int(port or 443)
    elif proto in ("http",):
        proto = "tcp"
        port = int(port or 80)
    elif proto not in ("tcp", "udp"):
        raise ControlPlaneError("protocol must be tcp or udp (http/https accepted)")
    port = int(port)

    def write():
        self.conn.execute(
            "INSERT OR IGNORE INTO rule_services(rule_id, protocol, port) VALUES (?, ?, ?)",
            (rule["id"], proto, port),
        )
        self.conn.execute(
            "UPDATE policy_rules SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (utc_now_iso(), rule["id"]),
        )
        return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "set-service"}

    return self._mutate("set %s-access service" % plane, "set rule service", write)


def set_rule_action(self, plane: str, name: str, action: str) -> dict:
    self.set_rule(plane, name)
    rule = self._require_rule(plane, name)
    action = str(action or "").strip().lower()
    if action not in ("allow", "deny"):
        raise ControlPlaneError("action must be allow or deny")

    def write():
        self.conn.execute(
            "UPDATE policy_rules SET action = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (action, utc_now_iso(), rule["id"]),
        )
        return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "action"}

    return self._mutate("set %s-access action" % plane, "set action", write)


def set_rule_description(self, plane: str, name: str, text: str) -> dict:
    self.set_rule(plane, name)
    rule = self._require_rule(plane, name)

    def write():
        self.conn.execute(
            "UPDATE policy_rules SET description = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (text, utc_now_iso(), rule["id"]),
        )
        return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "description"}

    return self._mutate("set %s-access description" % plane, "set description", write)


def set_rule_expires(self, plane: str, name: str, token: str) -> dict:
    """Set (24h / RFC3339 offset) or clear (never) the optional Rule expiry.

    WHITELIST allow Rules only. A relative duration is resolved once, here, to a
    UTC absolute time; nothing else about the Rule changes.
    """
    rule = self._require_rule(plane, name)
    expires_at = _rule_expiry.parse_expires(token)  # ValueError -> nothing changes
    import drlink_v24 as v24

    if expires_at is not None:
        if str(rule["action"]).lower() not in ("allow", "match"):
            raise ControlPlaneError(
                "Only an allow Rule can expire. Use 'expires never' or change the action first."
            )
        if str(v24.get_access_policy(self, plane).get("mode") or "").lower() == "blacklist":
            raise ControlPlaneError("A Rule in a BLACKLIST policy cannot expire.")

    def write():
        self.conn.execute(
            "UPDATE policy_rules SET expires_at = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (expires_at, utc_now_iso(), rule["id"]),
        )
        return {
            "entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name},
            "operation": "expires",
            "before": _rule_expiry.row_expires_at(rule) or "permanent",
            "after": expires_at or "permanent",
        }

    return self._mutate("set %s-access expires" % plane, "set rule expiry", write)


def set_rule_enabled(
    self, plane: str, name: str, enabled: bool, *, confirm: Optional[bool] = None
) -> dict:
    rule = self._require_rule(plane, name)

    def write():
        self.conn.execute(
            "UPDATE policy_rules SET enabled = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (1 if enabled else 0, utc_now_iso(), rule["id"]),
        )
        return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "enable" if enabled else "disable"}

    impact = None
    if not enabled and bool(rule["enabled"]):
        import drlink_v24 as v24

        impact = v24.last_enabled_rule_mutation_impact(
            self, plane, name, disabling=True
        )

    return self._mutate(
        "set %s-access enabled" % plane,
        "enable/disable rule",
        write,
        impact=impact,
        confirm=confirm,
    )


# --- fixed TCP --------------------------------------------------------
def set_fixed_tcp(self, name: str, *, dest_host: Optional[str] = None, dest_port: Optional[int] = None, destination_object: Optional[str] = None, listen_port: Optional[int] = None, enabled: Optional[bool] = None) -> dict:
    name = _validate_name(name, "Fixed TCP name")
    dest_obj_id = None
    if destination_object:
        obj = self.require_object(destination_object)
        dest_obj_id = obj["id"]
        vals = self._object_values(obj["id"])
        if obj["type"] == "host" and vals:
            dest_host = vals[0]
        if obj["type"] == "fqdn" and vals:
            dest_host = vals[0]

    def write():
        existing = self.conn.execute(
            "SELECT * FROM fixed_tcp WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()
        now = utc_now_iso()
        if existing:
            self.conn.execute(
                "UPDATE fixed_tcp SET dest_host = COALESCE(?, dest_host), dest_port = COALESCE(?, dest_port), "
                "destination_object_id = COALESCE(?, destination_object_id), listen_port = COALESCE(?, listen_port), "
                "enabled = COALESCE(?, enabled), row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (dest_host, dest_port, dest_obj_id, listen_port, (None if enabled is None else int(bool(enabled))), now, existing["id"]),
            )
            return {"entity": {"type": "fixed-tcp", "id": existing["id"], "name": name}, "operation": "update"}
        fid = _new_id("ftcp")
        lport = listen_port
        if lport is None:
            used = {r[0] for r in self.conn.execute("SELECT listen_port FROM fixed_tcp WHERE listen_port IS NOT NULL")}
            for candidate in range(6200, 6300):
                if candidate not in used:
                    lport = candidate
                    break
        self.conn.execute(
            "INSERT INTO fixed_tcp(id, name, listen_port, dest_host, dest_port, destination_object_id, enabled, row_version, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
            (fid, name, lport, dest_host, dest_port, dest_obj_id, int(bool(enabled)) if enabled is not None else 0, now, now),
        )
        return {"entity": {"type": "fixed-tcp", "id": fid, "name": name}, "operation": "create"}

    return self._mutate("set fixed-tcp %s" % name, "set fixed tcp", write)


def set_ai_principal(self, name: str, *, description: Optional[str] = None, enabled: Optional[bool] = None) -> dict:
    name = _validate_name(name, "AI Identity name")
    if name == OAUTH_UNBOUND_PRINCIPAL:
        raise ControlPlaneError("reserved AI Identity name")

    def write():
        existing = self.get_principal(name)
        now = utc_now_iso()
        if existing:
            self.conn.execute(
                "UPDATE ai_principals SET description = COALESCE(?, description), "
                "enabled = COALESCE(?, enabled), row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (description, None if enabled is None else int(bool(enabled)), now, existing["id"]),
            )
            return {"entity": {"type": "ai-principal", "id": existing["id"], "name": name}, "operation": "update"}
        pid = _new_id("aipr")
        self.conn.execute(
            "INSERT INTO ai_principals(id, name, description, enabled, credential_status, row_version, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, 'none', 1, ?, ?)",
            (pid, name, description or "", int(bool(enabled)) if enabled is not None else 0, now, now),
        )
        return {"entity": {"type": "ai-principal", "id": pid, "name": name}, "operation": "create"}

    return self._mutate("set ai-principal %s" % name, "set AI principal", write)


def ai_job_spool_status(self) -> dict:
    """Durable spool counters; no output content or paths are returned."""
    rows = self.conn.execute(
        "SELECT COALESCE(output_state,'legacy'),COUNT(*),"
        "COALESCE(SUM(CASE WHEN output_state='available' THEN output_size ELSE 0 END),0) "
        "FROM ai_jobs WHERE status='done' GROUP BY COALESCE(output_state,'legacy')"
    )
    result = {
        str(row[0]): {"jobs": int(row[1]), "bytes": int(row[2])}
        for row in rows
    }
    counter = self.conn.execute(
        "SELECT value FROM system_meta WHERE key='ai_job_spool_files_removed'"
    ).fetchone()
    result["cleanup"] = {
        "files_removed": int(counter[0]) if counter else 0,
    }
    return result


# --- Managed Hosts ------------------------------------------------------
def remove_client(self, selector: str, *, revoke_only: bool = False) -> dict:
    client = self.require_client(selector)
    ep = self.conn.execute(
        "SELECT o.* FROM objects o JOIN managed_endpoints e ON e.object_id = o.id WHERE e.client_id = ?",
        (client["id"],),
    ).fetchone()

    def write():
        if revoke_only:
            self.conn.execute(
                "UPDATE clients SET trust_status = 'revoked', connected = 0, updated_at = ? WHERE id = ?",
                (utc_now_iso(), client["id"]),
            )
            self.conn.execute(
                "DELETE FROM system_meta WHERE key = ?",
                (self._ai_agent_credential_key(client["id"]),),
            )
            return {"entity": {"type": "client", "id": client["id"]}, "operation": "revoke"}
        refs = []
        if ep:
            refs = self.object_references(ep["name"])
        self._retire_client_owned_state(client["id"])
        self.conn.execute(
            "DELETE FROM system_meta WHERE key = ?",
            (self._ai_agent_credential_key(client["id"]),),
        )
        if ep and refs:
            _transitions.transition(
                self.conn, "objects", ep["id"],
                frm=str(ep["status"] or "").lower(),
                frm_reason=ep["orphan_reason"], to="orphaned",
                updates={"orphan_reason": "Client removed", "updated_at": utc_now_iso()},
            )
            self.conn.execute(
                "UPDATE managed_endpoints SET client_id = NULL WHERE object_id = ?",
                (ep["id"],),
            )
        elif ep:
            self.conn.execute("DELETE FROM endpoint_addresses WHERE endpoint_object_id = ?", (ep["id"],))
            self.conn.execute("DELETE FROM managed_endpoints WHERE object_id = ?", (ep["id"],))
            self.conn.execute("DELETE FROM objects WHERE id = ?", (ep["id"],))
        self.conn.execute("DELETE FROM clients WHERE id = ?", (client["id"],))
        return {"entity": {"type": "client", "id": client["id"]}, "operation": "remove"}

    return self._mutate(
        "system revoke client" if revoke_only else "unset client %s" % selector,
        "revoke" if revoke_only else "remove client",
        write,
    )
