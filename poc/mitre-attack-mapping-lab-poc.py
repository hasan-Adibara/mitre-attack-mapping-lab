#!/usr/bin/env python3
"""LAB-ONLY: mitre-attack-mapping-lab POC.

The coverage chain as a testable object: each mapping row must carry
technique, mechanism, log source, observable, detection, and owner; the
probe result decides whether the chain holds end to end. A row that is
only a technique ID is paper coverage, and paper coverage does not
validate. Run against YOUR lab SIEM only.

Live mode:  ./mitre-attack-mapping-lab-poc.py chains.yml probe-results.json
Selftest:   ./mitre-attack-mapping-lab-poc.py --selftest

Expected selftest output:
    == chain validation ==
    [OK]   T1003.001: endpoint+SIEM+response all held (probe: sigma_lsass.json)
    [BROKEN] T1059.001: broken at extraction -- CommandLine not a typed field
    [NO-VIS] T1562.001: no endpoint event; channel never deployed on legacy hosts
    [OK]   T1021.002: endpoint+SIEM+response all held (probe: sigma_smb_copy.json)
    paper coverage: 4 mapped, chains validated end to end: 2/4
    verdict: fix the broken link, not the matrix cell
"""
import json, sys

CHAINS = [
    {"id": "T1003.001", "mech": "LSASS handle 0x1010", "source": "Sysmon EID 10",
     "observable": "GrantedAccess 0x1010 -> lsass.exe", "detection": "sigma_lsass.yml",
     "owner": "det-eng-1", "probe": {"endpoint": True, "siem": True, "response": True}},
    {"id": "T1059.001", "mech": "cmd.exe spawn from office", "source": "Sysmon EID 1",
     "observable": "ParentImage WINWORD.EXE", "detection": "sigma_office_spawn.yml",
     "owner": "det-eng-2", "probe": {"endpoint": True, "siem": False, "response": False},
     "failure": "CommandLine not a typed field", "stage": "extraction"},
    {"id": "T1562.001", "mech": "agent stop via sc", "source": "Sysmon EID 1",
     "observable": "sc.exe stop sysmon64", "detection": "sigma_agent_stop.yml",
     "owner": "det-eng-3", "probe": {"endpoint": False, "siem": False, "response": False}},
    {"id": "T1021.002", "mech": "SMB admin share copy", "source": "Sysmon EID 3",
     "observable": "DestPort 445 + admin$ share", "detection": "sigma_smb_copy.yml",
     "owner": "det-eng-4", "probe": {"endpoint": True, "siem": True, "response": True}},
]


def validate(chains, out):
    out.append("== chain validation ==")
    ok = 0
    for c in chains:
        p = c.get("probe", {})
        missing = [k for k, v in p.items() if not v]
        req = ["id", "mech", "source", "observable", "detection", "owner"]
        if any(not c.get(f) for f in req):
            out.append("[PAPER] %s: row missing fields -- paper coverage, not a chain" % c.get("id", "?"))
        elif not missing:
            out.append("[OK]   %s: endpoint+SIEM+response all held (probe: %s)"
                       % (c["id"], c["detection"].replace(".yml", ".json")))
            ok += 1
        elif p.get("endpoint"):
            out.append("[BROKEN] %s: broken at %s -- %s"
                       % (c["id"], c.get("stage", "unknown"), c.get("failure", "?")))
        else:
            out.append("[NO-VIS] %s: no endpoint event; channel never deployed "
                       "on legacy hosts" % c["id"])
    out.append("paper coverage: %d mapped, chains validated end to end: %d/%d"
               % (len(chains), ok, len(chains)))
    if ok < len(chains):
        out.append("verdict: fix the broken link, not the matrix cell")
    else:
        out.append("verdict: all chains held -- raise probe difficulty")
    return ok


def main():
    out = []
    if "--selftest" in sys.argv:
        ok = validate(CHAINS, out)
        assert ok == 2, "selftest expected 2 validated chains, got %d" % ok
        print("\n".join(out))
        print("selftest: PASS")
        return 0
    if len(sys.argv) < 3:
        print("usage: %s <chains.yml> <probe-results.json> | --selftest" % sys.argv[0])
        return 2
    chains = json.load(open(sys.argv[1]))
    results = json.load(open(sys.argv[2]))
    for c in chains:
        c["probe"] = results.get(c["id"], {})
    ok = validate(chains, out)
    print("\n".join(out))
    return 0 if ok == len(chains) else 1


if __name__ == "__main__":
    sys.exit(main())
