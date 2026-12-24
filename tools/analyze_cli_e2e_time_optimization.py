#!/usr/bin/env python3
"""Planning sensitivity only. Never runs a product command, mutates a host, or qualifies E2E."""
from copy import deepcopy
from collections import Counter
import json
import e2e_execution_plan as p
import cli_e2e_companion as c

# Every retained CLI scenario + companion cell is assigned once.
# Closure reviews J8 and J0 draw on receipts from other missions, not fresh replay.
MISSIONS = {
    "J0": "O-001 O-012 S-006 U-013 A-016 O-008",
    "J1": "U-009 O-002 O-003 A-012 S-023 C-001 C-002",
    "J2": "U-001 U-002 U-004 U-005 U-010 O-004 O-007 O-013 O-014 O-015 A-002 A-003 A-007 A-010 A-013 S-002 S-013 S-014 S-018 S-020 C-003 C-010",
    "J3": "U-003 U-006 U-012 A-001 A-004 A-005 S-001 C-005 C-007 DA-01 DA-02 DA-03 DA-04 DA-05 DA-08 DA-10",
    "J4": "A-018 S-017",
    "J5": "U-008 O-005 O-006 S-007 S-008 S-011 S-012 S-015 S-022 C-004 C-008 C-009 C-011 C-014 C-015",
    "J6": "S-009 S-021 O-009 O-010 O-011 A-008 A-009 A-011 A-014 A-015 A-017 A-019 A-020 S-010 C-012 C-013 DA-06 DA-07 DA-09",
    "J7": " ".join(f"P-{n:03d}" for n in range(1,25) if n not in (11,19)),
    "J8": "S-024 S-025",
    "M": "U-007 U-011 A-006 C-006 P-011 X-001 X-002 X-003 X-004 X-005 X-007 X-008 X-009 X-010",
    "OPTIONAL": "P-019",
}

# Residual CORE-minute hypotheses, NOT a change to the contract or measured durations.
# Cell minutes, current locks, dependency graph, sample count (unless separate
# sensitivity is selected), all scenarios and all criteria are unchanged.
# If qualified common evidence is absent, restore original budget for that step.
RESIDUAL = {
    "U-013":20,"O-012":8,"S-006":5,"U-001":15,"U-009":35,"O-003":35,"A-012":40,
    "S-023":12,"C-001":15,"C-002":25,"U-002":35,"U-004":30,"U-005":15,"U-010":35,
    "O-004":40,"O-006":25,"O-007":25,"O-013":25,"O-014":30,"O-015":20,
    "A-010":25,"A-013":30,"S-002":15,"S-013":20,"S-014":20,"S-018":20,"S-020":10,
    "C-003":25,"C-010":20,"U-003":40,"U-006":55,"U-012":55,"A-004":30,"A-005":35,
    "A-007":20,"S-001":5,"C-005":25,"C-007":30,"A-018":60,"S-017":90,"U-008":25,
    "O-005":25,"S-007":10,"S-008":30,"S-011":20,"S-012":20,"S-015":45,
    "S-024":35,"S-025":35,"C-004":35,"C-008":25,"C-009":25,"C-011":45,
    "C-014":30,"C-015":50,"O-008":10,"O-009":25,"O-010":10,"O-011":25,
    "A-008":25,"A-009":65,"A-011":35,"A-014":20,"A-015":80,"A-017":25,
    "A-019":80,"A-020":95,"S-009":30,"S-010":25,"S-021":40,"C-012":20,"C-013":30,
    "P-012":20,"P-014":25,"P-017":15,"P-018":0,"P-022":10,"P-023":20,"P-024":15,
    "A-016":20,"DA-01":35,"DA-02":30,"DA-03":15,"DA-04":30,"DA-05":30,"DA-06":30,
    "DA-07":20,"DA-08":20,"DA-09":30,"DA-10":20,
}

def main():
    assigned = [sid for sids in MISSIONS.values() for sid in sids.split()]
    assert len(assigned)==len(set(assigned))==126 and set(assigned)==set(p.PLAN)
    ids=p.cli_ids()
    assert set(ids)==set(assigned)-set(MISSIONS["M"].split())-{"P-019"}
    assert all(0<=v<=p.PLAN[s]["core"] for s,v in RESIDUAL.items())
    forms=c.variants()
    print(json.dumps({"all_scenario_and_da_ids":len(assigned),
                      "cli_work_items":len(ids),"command_forms":len(forms),
                      "command_platform_cells":sum(len(v["cells"]) for v in forms.values()),
                      "performance_cases":sum(p.PLAN[s]["cases"] for s in ids),
                      "mission_counts":{k:len(v.split()) for k,v in MISSIONS.items()},
                      "form_kinds":dict(Counter(v["kind"] for v in forms.values()))}))
    original=deepcopy(p.PLAN); old_case=p.CASE_MIN
    for fraction in (0,.5,1):
        for s,v in RESIDUAL.items():
            p.PLAN[s]["core"]=round(original[s]["core"]+fraction*(v-original[s]["core"]))
        # 16: current 60s + 3x300s. 6: only if the approved profile accepts
        # 3 independent point samples within one 300s steady window.
        for window in (16,6):
            p.CASE_MIN=window
            for recovery in (False,True):
                z=p.simulate(ids,p.estate_hosts(),recovery)
                print(json.dumps({"reuse_fraction":fraction,"case_minutes":window,
                   "recovery_server_assigned":recovery,
                   "wall_minutes":z["minutes"],"functional_server_exclusive_minutes":z["server_alone_minutes"],
                   "serial_minutes":z["serial_minutes"]}))
    p.PLAN.clear();p.PLAN.update(original);p.CASE_MIN=old_case

if __name__=="__main__":
    main()
