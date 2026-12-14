#!/usr/bin/env python3
"""Disposable actual Allocator TLS listener for the NRA load driver.

No installed configuration, public endpoint, enrollment side effect or
mock authorization. The parent creates synthetic enrolled identities and
the real registry, nonce store, signatures, response MAC and policy apply.
"""
import importlib.util
import json
import signal
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_pki


def main(root, record):
    root, record = Path(root).resolve(), Path(record).resolve()
    if record.parent != root or record.name != "fixture-enrollment.json":
        raise RuntimeError("invalid isolated fixture enrollment path")
    spec = importlib.util.spec_from_file_location(
        "nra_actual_allocator", ROOT / "server/frp-port-allocator.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    cfg = {
        "control_plane_root": str(root),
        "registry_file": str(root / "registry.json"),
        "enrollments_dir": str(root / "enrollments"),
        "token_file": str(root / "fixture-token"),
    }
    config = root / "allocator-fixture.json"
    config.write_text(json.dumps(cfg))
    config.chmod(0o600)
    allocator = module.Allocator(str(config))
    state = module.empty_registry()
    for machine, pub, mac, name in json.loads(record.read_text()):
        state["clients"][machine] = {
            "hostname": name, "services": {}, "mgmt_status": "enrolled",
            "mgmt_pubkey": pub, "mgmt_mac_key": mac,
        }
    module.atomic_write_json(cfg["registry_file"], state)
    pki = frp_pki.ensure_pki(str(root / "pki"), "127.0.0.1")
    context = module.allocator_ssl_context({
        "tls_server_cert": pki["server_crt"],
        "tls_server_key": pki["server_key"],
    })
    server = module.make_allocator_server(allocator, "127.0.0.1", 0, context)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    thread = None
    try:
        server.enable_native_ingress()
        server.enable_native_deferred()
        if (server.native_accept is None or server.native_framed_stream is None
                or server.native_deferred is None):
            raise RuntimeError("actual native management paths are unavailable")
        thread = threading.Thread(target=server.serve_forever,
                                  kwargs={"poll_interval": .05})
        thread.start()
        ready = root / "management-ready"
        pending = root / "management-ready.tmp"
        pending.write_text("https://127.0.0.1:%d" % server.server_address[1])
        pending.replace(ready)
        stop.wait()
    finally:
        try:
            if thread is not None:
                server.shutdown()
                thread.join(timeout=5)
                if thread.is_alive():
                    raise RuntimeError("allocator fixture listener did not stop")
        finally:
            server.server_close()


if __name__ == "__main__":
    main(*sys.argv[1:])
