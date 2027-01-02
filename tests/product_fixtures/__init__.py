"""What only tests need from the product modules: editors for one stored value at a time,
and an in-process management server.

The product changes its state through drlink_v24 and serves management requests in the
allocator, so these live here. Importing this package puts them into the modules. What a module
has itself stays: tools/retro_detect.py runs current tests on earlier versions of the product.
"""
from pathlib import Path

import drlink_control_plane
import drlink_mgmt_sync
import frp_mgmt_auth


def _run(name, module, target=None):
    source = Path(__file__).with_name(name)
    own = dict(module.__dict__)
    exec(compile(source.read_text(encoding="utf-8"), str(source), "exec"),
         module.__dict__, module.__dict__ if target is None else target)
    module.__dict__.update(own)


_run("mgmt_auth.py", frp_mgmt_auth)
_run("mgmt_sync.py", drlink_mgmt_sync)
_methods = {}
_run("control_plane.py", drlink_control_plane, _methods)
for _name, _value in _methods.items():
    if callable(_value) and not hasattr(drlink_control_plane.ControlPlane, _name):
        setattr(drlink_control_plane.ControlPlane, _name, _value)
