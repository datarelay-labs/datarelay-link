#!/usr/bin/env python3
"""Run the native IE/AP firewall qualification on approved disposable guests.

The Server is redeployed by its owner between invocations (Direct, Single-443,
then its original mode). This driver changes only the selected guest's egress
firewall and its marked hosts entry. It never changes Server Internet Access.
"""
from __future__ import annotations

import argparse
import atexit
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shlex
import tempfile
import time
import subprocess
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "lib"))
import entry_command  # noqa: E402

START_HOSTS = ("frp-e2e-ubuntu24", "frp-e2e-rocky9")
FOLLOWUP_HOSTS = ("frp-e2e-al2023", "frp-e2e-debian12", "frp-e2e-debian13",
                  "frp-e2e-ubuntu22", "frp-e2e-ubuntu26", "frp-e2e-rocky8")
FORBIDDEN = ("frp-e2e-client", "frp-e2e-linux114", "frp-e2e-rocky9-rescue",
             "frp-e2e-aws", "frp-e2e-windows", "frp-e2e-kvm", "dev-drlink")
MODES = ("direct", "single443")
SCENARIOS = ("fresh-install", "server-local-update", "partial-repair",
            "same-build-reinstall", "remote-service-traffic")
MARKER = "# drlink-ieap-run"
SAFE_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}\Z")
SSH_CONTROL_DIR = None


def close_ssh_masters():
    if SSH_CONTROL_DIR is None:
        return
    for alias in ("frp-e2e-server",) + START_HOSTS + FOLLOWUP_HOSTS:
        subprocess.run(["ssh", "-O", "exit", "-o", "ControlPath=" +
                        str(Path(SSH_CONTROL_DIR) / "cm-%C"), alias],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    try:
        Path(SSH_CONTROL_DIR).rmdir()
    except OSError:
        pass


def plan(hosts=START_HOSTS, mode="direct", scenarios=None, allow_reenroll=False,
         proxy_variants=None):
    selected = list(scenarios or ("server-local-update", "partial-repair",
                                  "same-build-reinstall", "remote-service-traffic"))
    if "fresh-install" in selected and not allow_reenroll:
        selected.remove("fresh-install")
    variants = list(proxy_variants or ("none", "customer-connect",
                                       "customer-connect-basic-auth"))
    return {
        "server": "frp-e2e-server (owner-operated sequential redeploy; current mode: %s)" % mode,
        "server_internet_access_rules": "read-only; never changed",
        "hosts": list(hosts), "modes": list(MODES), "selected_mode": mode,
        "scenarios": selected,
        "fresh_install": ("RUN only with --allow-reenroll" if allow_reenroll else
                          "NOT_RUN: re-enrollment can lose existing Remote Services; owner approval pending"),
        "proxy_variants": variants,
        "proxy_variant_notes": {
            "customer-connect": "Agent CLI set proxy; cleanup unsets only a run-added setting",
            "customer-connect-basic-auth": "NOT_RUN: CLI requires interactive credential entry; driver will not expose credentials in argv/logs",
        },
        "ssh": "one multiplexed master per host; retries limited to SSH connection setup",
        "guest_egress": "nft inet drlink_ieap; Server HTTPS only without proxy, approved customer proxy only with AP",
        "cleanup": ["delete run-owned nft table", "remove marked hosts entry",
                    "stop 45-minute failsafe", "remove run-owned Remote Service and fixture",
                    "leave Agent installed and enrolled Direct"],
        "protected_hosts_touched": [],
    }


def ssh(alias: str, script: str, timeout=900, control_path=None):
    options = ["-o", "BatchMode=yes"]
    if control_path is None and SSH_CONTROL_DIR is not None:
        control_path = Path(SSH_CONTROL_DIR) / "cm-%C"
    if control_path is not None:
        options += ["-o", "ControlMaster=auto", "-o", "ControlPersist=15m",
                    "-o", "ControlPath=" + str(control_path)]
    command = ["ssh"] + options + [alias, "sudo", "bash", "-s"]
    for attempt in range(3):
        result = subprocess.run(command, input=script, check=False, timeout=timeout,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        setup_failure = (result.returncode == 255 and not result.stdout and
                         any(marker in result.stderr.lower() for marker in (
                             "could not resolve hostname", "connection timed out",
                             "connection refused", "no route to host", "connect to host")))
        if not setup_failure:
            if result.returncode:
                raise subprocess.CalledProcessError(result.returncode, command,
                                                    output=result.stdout, stderr=result.stderr)
            return result
        if attempt == 2:
            raise subprocess.CalledProcessError(result.returncode, command,
                                                output=result.stdout, stderr=result.stderr)
        print("CONNECT_RETRY host=%s attempt=%d/3" % (alias, attempt + 2),
              file=sys.stderr, flush=True)
        time.sleep(2 ** attempt)


def redact(text, secrets_to_hide=()):
    value = str(text or "")
    for secret in secrets_to_hide:
        if secret:
            value = value.replace(secret, "[REDACTED]")
    value = re.sub(r"(?i)(authorization\s*:\s*)[^\r\n]+", r"\1[REDACTED]", value)
    value = re.sub(r"(?i)(https?://)[^\s\"']+", r"\1[REDACTED_URL]", value)
    value = re.sub(r"(?i)(token|secret|registration(?:_code)?|ticket)(\s*[=:]\s*)[^\s,;]+",
                   r"\1\2[REDACTED]", value)
    lines = value.splitlines()
    return "\n".join(lines[-60:])


def guest_script(server_ip, server_host, server_port, command_text, proxy_url, repo_url,
                 service_object, remote_service, traffic_marker, scenarios=None,
                 allow_reenroll=False):
    ip = str(ipaddress.IPv4Address(server_ip))
    host = server_host
    if not SAFE_HOST.fullmatch(host) or host in ("localhost",) or "/" in host:
        raise ValueError("invalid Server TLS hostname")
    if not 1 <= server_port <= 65535:
        raise ValueError("invalid Server management port")
    # The private bootstrap file is an input, but it must contain only the
    # owner's one-line Zero-Touch command. A newline here would turn the
    # quoted assignment below into an arbitrary second shell command when the
    # generated script later executes the file with bash.
    scenarios = tuple(scenarios or ("server-local-update", "partial-repair",
                                    "same-build-reinstall", "remote-service-traffic"))
    if any(item not in SCENARIOS for item in scenarios):
        raise ValueError("unknown IE/AP scenario")
    if "fresh-install" in scenarios and not allow_reenroll:
        raise ValueError("fresh-install requires --allow-reenroll")
    if command_text and ("\n" in command_text or "\r" in command_text or
            entry_command.parse(command_text) is None):
        raise ValueError("bootstrap file does not contain the expected Zero-Touch command")
    proxy_rule = ""
    proxy_hosts_row = ""
    if proxy_url:
        from urllib.parse import urlsplit
        parsed = urlsplit(proxy_url)
        if parsed.scheme != "http" or not parsed.hostname or parsed.port is None:
            raise ValueError("customer proxy must be an explicit http://host:port CONNECT proxy")
        if parsed.username or parsed.password:
            raise ValueError("proxy credentials must not be embedded in command arguments")
        proxy_host = parsed.hostname
        try:
            proxy_ip = str(ipaddress.IPv4Address(proxy_host))
        except ipaddress.AddressValueError:
            if not SAFE_HOST.fullmatch(proxy_host):
                raise ValueError("invalid customer proxy host")
            proxy_ip = "221.139.249.108" if proxy_host == "dev-drproxy" else None
        if proxy_ip is None:
            raise ValueError("proxy DNS is disallowed; provide the approved dev-drproxy alias")
        if proxy_host == "dev-drproxy":
            proxy_hosts_row = "221.139.249.108 dev-drproxy %s" % MARKER
        elif proxy_ip != "221.139.249.108":
            raise ValueError("only the owner-approved dev-drproxy endpoint is allowed")
        proxy_rule = "ip daddr %s tcp dport %d accept" % (proxy_ip, parsed.port)
    if repo_url:
        from urllib.parse import urlsplit
        parsed_repo = urlsplit(repo_url)
        if parsed_repo.scheme != "https" or not parsed_repo.hostname or not SAFE_HOST.fullmatch(parsed_repo.hostname):
            raise ValueError("repository control URL must be an HTTPS URL with a valid hostname")
    hosts_row = "%s %s %s" % (ip, host, MARKER)
    if proxy_hosts_row:
        hosts_row += "\n" + proxy_hosts_row
    cmd_q = shlex.quote(command_text)
    proxy_q = shlex.quote(proxy_url or "")
    proxy_rule_line = ("        " + proxy_rule + "\n") if proxy_rule else ""
    server_rule_line = "" if proxy_url else "nft add rule inet drlink_ieap output ip daddr %s tcp dport %d accept\n" % (ip, server_port)
    repo_test = ("if curl --connect-timeout 5 --max-time 10 -fsS -o /dev/null " +
                 "--noproxy '*' " + shlex.quote(repo_url) + " >/dev/null 2>&1; then "
                 "echo 'CONTROL_FAIL repository HTTPS unexpectedly succeeded' >&2; exit 31; fi") if repo_url else ":"
    if proxy_url:
        proxy_export = ("export DRLINK_CUSTOMER_PROXY=%s http_proxy=%s https_proxy=%s "
                        "HTTP_PROXY=%s HTTPS_PROXY=%s; "
                        "export no_proxy=\"${no_proxy:+$no_proxy,}localhost,127.0.0.1\"; "
                        "export NO_PROXY=\"${NO_PROXY:+$NO_PROXY,}localhost,127.0.0.1\"") % (
                            proxy_q, proxy_q, proxy_q, proxy_q, proxy_q)
    else:
        proxy_export = "unset DRLINK_CUSTOMER_PROXY http_proxy https_proxy HTTP_PROXY HTTPS_PROXY"
    for label, value in (("Service Object", service_object), ("Remote Service", remote_service)):
        if not re.fullmatch(r"[a-z][a-z0-9-]{2,47}", value):
            raise ValueError("invalid run-owned %s name" % label)
    if not re.fullmatch(r"IEAP-[a-f0-9]{16}", traffic_marker):
        raise ValueError("invalid remote-traffic marker")
    install_block = ": # re-enrollment scenario not selected"
    if "fresh-install" in scenarios:
        install_block = r'''old_machine_id=$(cat "$IEAP_CLIENT_ID_FILE" 2>/dev/null || true)
test -x "$IEAP_UNINSTALL_CLIENT"
"$IEAP_UNINSTALL_CLIENT"
test ! -e "$IEAP_CLIENT_STATE"
printf '%s' "$BOOTSTRAP_COMMAND" > "$IEAP_RUN_DIR/drlink-ieap-bootstrap.sh"
chmod 0600 "$IEAP_RUN_DIR/drlink-ieap-bootstrap.sh"
bash "$IEAP_RUN_DIR/drlink-ieap-bootstrap.sh" >"$IEAP_RUN_DIR/drlink-ieap-install.log" 2>&1
if grep -qi 'already installed' "$IEAP_RUN_DIR/drlink-ieap-install.log"; then echo 'FRESH_INSTALL_FAILED already-installed response' >&2; exit 52; fi
new_machine_id=$(cat "$IEAP_CLIENT_ID_FILE" 2>/dev/null || true)
test -n "$new_machine_id" && test "$new_machine_id" != "$old_machine_id"
rm -f "$IEAP_RUN_DIR/drlink-ieap-bootstrap.sh" "$IEAP_RUN_DIR/drlink-ieap-install.log"
'''
    proxy_agent_block = ""
    if proxy_url:
        proxy_agent_block = r'''if drlink show proxy | grep -Fq 'not set (Direct)'; then
  drlink set proxy %s
  touch /run/drlink-ieap-proxy-added
else
  echo 'AP_VARIANT_NOT_RUN existing Agent proxy is preserved' >&2; exit 53
fi
''' % proxy_q
    lifecycle = []
    if "server-local-update" in scenarios:
        lifecycle.append("drlink system update product")
    if "partial-repair" in scenarios:
        lifecycle.append('install_bin=$(command -v frpc || true); [ -n "$install_bin" ] || install_bin=/usr/local/bin/frpc; test -f "$install_bin"; rm -f "$install_bin"; drlink system update product; test -f "$install_bin"')
    if "same-build-reinstall" in scenarios:
        lifecycle.append('repair_out=$(mktemp); drlink system update product >"$repair_out" 2>&1; grep -qi "not needed\\|same build\\|already current" "$repair_out"; rm -f "$repair_out"')
    lifecycle_block = "\n".join(lifecycle) if lifecycle else ": # lifecycle scenarios NOT_RUN"
    return r'''set -Eeuo pipefail
IEAP_HOSTS_FILE=${DRLINK_E2E_HOSTS_FILE:-/etc/hosts}
IEAP_RUN_DIR=${DRLINK_E2E_RUN_DIR:-/run}
IEAP_CLIENT_STATE=${DRLINK_E2E_CLIENT_STATE:-/etc/frp/client-state.json}
IEAP_CLIENT_ID_FILE=${DRLINK_E2E_CLIENT_ID_FILE:-/etc/frp/client-id}
IEAP_UNINSTALL_CLIENT=${DRLINK_E2E_UNINSTALL_CLIENT:-/usr/local/lib/drlink/uninstall-client.sh}
export IEAP_HOSTS_FILE IEAP_RUN_DIR IEAP_CLIENT_STATE IEAP_CLIENT_ID_FILE IEAP_UNINSTALL_CLIENT
TABLE=inet\ drlink_ieap
FAILSAFE=drlink-ieap-failsafe
MARKER=%s
cleanup() {
  rm -f "$IEAP_RUN_DIR/drlink-ieap-bootstrap.sh" "$IEAP_RUN_DIR/drlink-ieap-counters"
  nft delete table inet drlink_ieap 2>/dev/null || true
  if [ -f "$IEAP_RUN_DIR/drlink-ieap-proxy-added" ]; then
    printf 'y\n' | drlink unset proxy >/dev/null 2>&1 || { echo PROXY_RESTORE_FAILED >&2; return 54; }
    rm -f "$IEAP_RUN_DIR/drlink-ieap-proxy-added"
  fi
  sed -i "\\|$MARKER$|d" "$IEAP_HOSTS_FILE"
  systemctl stop "$FAILSAFE.timer" "$FAILSAFE.service" 2>/dev/null || true
}
trap cleanup EXIT INT TERM
systemd-run --quiet --unit="$FAILSAFE" --setenv=IEAP_HOSTS_FILE="$IEAP_HOSTS_FILE" --on-active=45min /bin/bash -c 'nft delete table inet drlink_ieap 2>/dev/null || true; sed -i "\\|# drlink-ieap-run$|d" "$IEAP_HOSTS_FILE"'
printf '%%s\n' %s >> "$IEAP_HOSTS_FILE"
nft add table inet drlink_ieap
nft 'add chain inet drlink_ieap output { type filter hook output priority 0; policy drop; }'
nft add rule inet drlink_ieap output oifname lo accept
nft add rule inet drlink_ieap output ct state established,related accept
%s
%s
nft add rule inet drlink_ieap output counter drop
# Required controls: management HTTPS works; external and repository HTTPS fail.
%s
curl --connect-timeout 5 --max-time 15 -kfsS -o /dev/null https://%s:%d/healthz
if curl --noproxy '*' --connect-timeout 5 --max-time 10 -fsS -o /dev/null https://example.com/; then
  echo 'CONTROL_FAIL external HTTPS unexpectedly succeeded' >&2; exit 30
fi
%s
%s
BOOTSTRAP_COMMAND=%s
%s
%s
systemctl is-active --quiet drlink-client
state="$IEAP_CLIENT_STATE"
test -s "$state"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("ENROLLED=" + str(bool(d.get("machine_id"))))' "$state" | grep -qx ENROLLED=True
%s
if [ %s = yes ]; then
mkdir -p "$IEAP_RUN_DIR/drlink-ieap-http"
printf '%%s\n' %s > "$IEAP_RUN_DIR/drlink-ieap-http/index.html"
nohup python3 -m http.server 18080 --bind 127.0.0.1 --directory "$IEAP_RUN_DIR/drlink-ieap-http" \
  >"$IEAP_RUN_DIR/drlink-ieap-http.log" 2>&1 </dev/null &
echo $! > "$IEAP_RUN_DIR/drlink-ieap-http.pid"
for attempt in 1 2 3 4 5; do
  curl -fsS http://127.0.0.1:18080/ >/dev/null && break
  sleep 1
done
curl -fsS http://127.0.0.1:18080/ | grep -Fq %s
drlink system synchronize
drlink set remote-service %s destination this-host service %s enabled
endpoint=$(drlink show remote-service %s | sed -n 's/^Endpoint[[:space:]]*: .*:\([0-9][0-9]*\)$/\1/p' | tail -n1)
case "$endpoint" in ''|*[!0-9]*) echo 'REMOTE_SERVICE_ENDPOINT_MISSING' >&2; exit 41;; esac
echo "IEAP_REMOTE_ENDPOINT=$endpoint"
fi
nft -a list table inet drlink_ieap | sed -E 's/(token|secret|registration[^ ]*)=[^ ]+/\\1=[REDACTED]/Ig' > "$IEAP_RUN_DIR/drlink-ieap-counters"
echo 'IEAP_COUNTERS_BEGIN'
cat "$IEAP_RUN_DIR/drlink-ieap-counters"
rm -f "$IEAP_RUN_DIR/drlink-ieap-counters"
echo 'IEAP_GUEST_SCENARIOS_COMPLETE'
''' % (shlex.quote(MARKER), shlex.quote(hosts_row),
       server_rule_line.rstrip(), proxy_rule_line, proxy_export, host, server_port,
       repo_test, proxy_export, cmd_q, install_block, proxy_agent_block,
       lifecycle_block,
       "yes" if "remote-service-traffic" in scenarios else "no",
       shlex.quote(traffic_marker), shlex.quote(traffic_marker),
       shlex.quote(remote_service), shlex.quote(service_object),
       shlex.quote(remote_service))


def server_service_object_script(service_object):
    if not re.fullmatch(r"[a-z][a-z0-9-]{2,47}", service_object):
        raise ValueError("invalid run-owned Service Object name")
    return "set -Eeuo pipefail\ndrlink set service-object %s type tcp port 18080\n" % shlex.quote(service_object)


def server_probe_script(port, marker):
    if not 1 <= int(port) <= 65535 or not re.fullmatch(r"IEAP-[a-f0-9]{16}", marker):
        raise ValueError("invalid Remote Service probe")
    return ("set -Eeuo pipefail\ncurl --connect-timeout 5 --max-time 15 -fsS "
            "http://127.0.0.1:%d/ | grep -Fq %s\necho IEAP_REMOTE_SERVICE_TRAFFIC_PASS\n" %
            (int(port), shlex.quote(marker)))


def agent_service_cleanup_script(remote_service):
    if not re.fullmatch(r"[a-z][a-z0-9-]{2,47}", remote_service):
        raise ValueError("invalid run-owned Remote Service name")
    return ("set -Eeuo pipefail\nprintf 'y\\n' | drlink unset remote-service %s "
            ">/dev/null 2>&1 || true\n"
            "if drlink show remote-service %s >/dev/null 2>&1; then echo REMOTE_SERVICE_CLEANUP_FAILED >&2; exit 42; fi\n"
            "if [ -s /run/drlink-ieap-http.pid ]; then kill \"$(cat /run/drlink-ieap-http.pid)\" 2>/dev/null || true; fi\n"
            "if [ -f /run/drlink-ieap-proxy-added ]; then printf 'y\\n' | drlink unset proxy >/dev/null 2>&1; rm -f /run/drlink-ieap-proxy-added; fi\n"
            "rm -rf /run/drlink-ieap-http /run/drlink-ieap-http.pid /run/drlink-ieap-http.log\n" %
            (shlex.quote(remote_service), shlex.quote(remote_service)))


def server_service_cleanup_script(service_object):
    if not re.fullmatch(r"[a-z][a-z0-9-]{2,47}", service_object):
        raise ValueError("invalid run-owned Service Object name")
    return ("set -Eeuo pipefail\nprintf 'y\\n' | drlink unset service-object %s >/dev/null 2>&1 || true\n"
            "if drlink show service-object %s >/dev/null 2>&1; then echo SERVICE_OBJECT_CLEANUP_FAILED >&2; exit 43; fi\n" %
            (shlex.quote(service_object), shlex.quote(service_object)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="print the plan without SSH or host changes")
    parser.add_argument("--host", action="append", choices=START_HOSTS + FOLLOWUP_HOSTS)
    parser.add_argument("--mode", choices=MODES, required=False, default="direct",
                        help="mode already deployed by the owner on frp-e2e-server")
    parser.add_argument("--scenarios", nargs="+", choices=SCENARIOS,
                        help="scenarios to run; defaults omit fresh-install")
    parser.add_argument("--allow-reenroll", action="store_true",
                        help="explicitly allow the fresh-install scenario to uninstall/re-enroll an Agent")
    parser.add_argument("--server-ip")
    parser.add_argument("--server-host")
    parser.add_argument("--server-port", type=int, default=443)
    parser.add_argument("--bootstrap-dir", type=Path,
                        help="private directory with one unique command per host/mode/proxy: <host>-<mode>-<variant>.txt")
    parser.add_argument("--repo-url", help="one distro repository HTTPS URL used for the blocked-egress control")
    parser.add_argument("--customer-proxy-file", type=Path,
                        help="0600 file containing customer CONNECT URL without credentials")
    parser.add_argument("--customer-proxy-basic-auth-file", type=Path,
                        help="0600 file containing customer CONNECT URL with Basic auth")
    parser.add_argument("--execute", action="store_true", help="perform approved native guest actions")
    args = parser.parse_args()
    hosts = tuple(args.host or START_HOSTS)
    if len(set(hosts)) != len(hosts) or any(host in FORBIDDEN for host in hosts):
        parser.error("duplicate or protected host alias")
    if args.dry_run:
        chosen = args.scenarios or list(SCENARIOS[1:])
        variants = ["none"]
        if args.customer_proxy_file:
            variants.append("customer-connect")
        if args.customer_proxy_basic_auth_file:
            variants.append("customer-connect-basic-auth")
        print(json.dumps(plan(hosts, args.mode, chosen, args.allow_reenroll, variants), indent=2))
        return 0
    if not args.execute:
        parser.error("select --dry-run or explicit --execute")
    selected_scenarios = args.scenarios or ["server-local-update", "partial-repair",
                                            "same-build-reinstall", "remote-service-traffic"]
    if not args.server_ip or not args.server_host or not args.repo_url:
        parser.error("--execute requires --server-ip, --server-host, and --repo-url")
    if "fresh-install" in selected_scenarios and not args.allow_reenroll:
        parser.error("fresh-install requires --allow-reenroll")
    if "fresh-install" in selected_scenarios and args.bootstrap_dir is None:
        parser.error("fresh-install requires --bootstrap-dir")
    try:
        def read_private(path, label):
            if path is None:
                return None
            info = path.lstat()
            if not path.is_file() or path.is_symlink() or info.st_mode & 0o077:
                parser.error(label + " must be a private regular file (mode 0600)")
            return path.read_text(encoding="utf-8").strip()

        if args.bootstrap_dir is not None and (args.bootstrap_dir.is_symlink() or not args.bootstrap_dir.is_dir() or args.bootstrap_dir.stat().st_mode & 0o077):
            parser.error("bootstrap directory must be private (mode 0700)")
        customer_proxy = read_private(args.customer_proxy_file, "customer proxy file")
        basic_proxy = read_private(args.customer_proxy_basic_auth_file, "Basic-auth proxy file")
        if args.customer_proxy_file and not customer_proxy:
            parser.error("customer-connect requires --customer-proxy-file")
        from urllib.parse import urlsplit
        if customer_proxy and (urlsplit(customer_proxy).username or urlsplit(customer_proxy).password):
            parser.error("unauthenticated customer proxy file must not contain credentials")
        if basic_proxy and not (urlsplit(basic_proxy).username and urlsplit(basic_proxy).password):
            parser.error("Basic-auth proxy file must contain username and password")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    variants = [("none", None)]
    if customer_proxy:
        variants.append(("customer-connect", customer_proxy))
    if basic_proxy:
        print("NOT_RUN proxy=customer-connect-basic-auth: product CLI requires interactive credential entry; no secret automation", file=sys.stderr)
    global SSH_CONTROL_DIR
    SSH_CONTROL_DIR = tempfile.mkdtemp(prefix="ieap-")
    Path(SSH_CONTROL_DIR).chmod(0o700)
    atexit.register(close_ssh_masters)
    for variant, proxy in variants:
        for alias in hosts:
            run_tag = secrets.token_hex(8)
            service_object = "ieap-obj-" + run_tag
            remote_service = "ieap-rs-" + run_tag
            traffic_marker = "IEAP-" + run_tag
            command_path = (args.bootstrap_dir / ("%s-%s-%s.txt" % (alias, args.mode, variant))) if args.bootstrap_dir else None
            try:
                command_text = read_private(command_path, "Zero-Touch command file") if "fresh-install" in selected_scenarios else ""
                script = guest_script(args.server_ip, args.server_host, args.server_port,
                                      command_text, proxy, args.repo_url, service_object,
                                      remote_service, traffic_marker, selected_scenarios,
                                      args.allow_reenroll)
            except (OSError, ValueError) as exc:
                parser.error("%s: %s" % (command_path.name if command_path else "scenario", exc))
            print("RUN host=%s mode=%s proxy=%s" % (alias, args.mode, variant), flush=True)
            failure = None
            cleanup_failed = False
            try:
                control_path = Path(SSH_CONTROL_DIR) / "cm-%C"
                if "remote-service-traffic" in selected_scenarios:
                    ssh("frp-e2e-server", server_service_object_script(service_object), control_path=control_path)
                result = ssh(alias, script, control_path=control_path)
                endpoint_lines = [line.partition("=")[2] for line in result.stdout.splitlines()
                                  if line.startswith("IEAP_REMOTE_ENDPOINT=")]
                if "remote-service-traffic" in selected_scenarios and (len(endpoint_lines) != 1 or not endpoint_lines[0].isdigit()):
                    raise RuntimeError("Agent did not return one Remote Service endpoint")
                if "remote-service-traffic" in selected_scenarios:
                    probe = ssh("frp-e2e-server", server_probe_script(int(endpoint_lines[0]), traffic_marker), control_path=control_path)
                    if "IEAP_REMOTE_SERVICE_TRAFFIC_PASS" not in probe.stdout:
                        raise RuntimeError("Server Remote Service probe did not confirm traffic")
            except subprocess.CalledProcessError as exc:
                failure = "exit=%s\n%s" % (exc.returncode, redact((exc.output or "") + "\n" + (exc.stderr or ""), [command_text, proxy or ""]))
            except RuntimeError as exc:
                failure = str(exc)
            finally:
                try:
                    ssh(alias, agent_service_cleanup_script(remote_service), control_path=Path(SSH_CONTROL_DIR) / "cm-%C")
                except subprocess.SubprocessError:
                    print("CLEANUP_REQUIRED agent_remote_service=%s" % remote_service,
                          file=sys.stderr, flush=True)
                    cleanup_failed = True
                try:
                    ssh("frp-e2e-server", server_service_cleanup_script(service_object), control_path=Path(SSH_CONTROL_DIR) / "cm-%C")
                except subprocess.SubprocessError:
                    print("CLEANUP_REQUIRED server_service_object=%s" % service_object,
                          file=sys.stderr, flush=True)
                    cleanup_failed = True
            if failure:
                print("FAIL host=%s mode=%s proxy=%s: %s" %
                      (alias, args.mode, variant, failure), file=sys.stderr, flush=True)
                return 1
            if cleanup_failed:
                print("FAIL host=%s mode=%s proxy=%s: temporary service cleanup not verified" %
                      (alias, args.mode, variant), file=sys.stderr, flush=True)
                return 1
            in_counters = False
            for line in result.stdout.splitlines():
                if line == "IEAP_COUNTERS_BEGIN":
                    in_counters = True
                    continue
                if line == "IEAP_GUEST_SCENARIOS_COMPLETE":
                    in_counters = False
                    continue
                if in_counters and re.fullmatch(r".*counter packets [0-9]+ bytes [0-9]+.*", line):
                    print("COUNTER " + line.strip())
            print("PASS host=%s mode=%s proxy=%s" % (alias, args.mode, variant), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
