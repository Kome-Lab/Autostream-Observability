"""Source, admission and result guards for only the WS5-03 synthetic CI job."""
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

REPOSITORY = "Kome-Lab/Autostream-Observability"
BASE = "14da2031a46c755c9201f94ac57a7a2a99f8d0b9"
BASE_TREE = "03fa15011a3b20ab2369940e29e84eda3588b394"
SCOPE = {
    "internal/incidentlifecycle/recorder.go": "a0fba79640b9b8293abfe97857f8186fc28d39dcb1bd7c8b9286c8614d3f9b0d",
    "internal/incidentlifecycle/recorder_test.go": "2186874a4bdaed96166f7b5cb03467dcdb88cc1a8c1909bd441b071e061aee0a",
    "internal/incidentlifecycle/transition.go": "b98badeb370599212793039d40b253916fd0d6c6d1c4e3d4c4b557c154588911",
    "internal/incidentlifecycle/testdata/ws503-mariadb-fixture.sql": "2c14b7b1ed8f42bce0832d523b637d3de8ad35b825e80009134d1f7c6b0591f5",
}
PARENTS = {
    "incident": (
        "TestWS503NormalUpdateKeepsOrigin",
        "TestWS503ConcurrentSameVersionHasOneWriter",
        "TestWS503OldGenerationCannotReopenResolved",
        "TestWS503DuplicateSignalDoesNotWrite",
        "TestWS503ResolveVersusDiagnostic",
        "TestWS503LostAcknowledgementLookupOnly",
        "TestWS503ReopenedRecorderUsesOriginalReceipt",
    ),
    "store": (
        "TestMemoryStoreDeduplicatesOpenIncidents",
        "TestMemoryIncidentHistoryUsesStableCursor",
        "TestMemoryStoreUpdatesIncidentStatus",
        "TestMemoryStorePreservesResolvedIncidentWhenSameProblemRecurs",
        "TestMemoryStoreRejectsTerminalIncidentRollback",
        "TestMemoryStoreAutoResolvesMatchingActiveIncident",
        "TestMemoryStoreRepeatedTerminalStatusPreservesRecoveryProvenance",
        "TestMemoryStoreEscalatesActiveIncidentSeverityWithoutReplacingHistory",
    ),
}
CHILDREN = {
    "incident": ("TestWS503ResolveVersusDiagnostic/resolve",
                 "TestWS503ResolveVersusDiagnostic/record_diagnostic"),
    "store": (),
}


def require(ok, reason):
    if not ok:
        raise SystemExit("WS503_BLOCKED " + reason)


def positive(s):
    return bool(re.fullmatch(r"[1-9][0-9]{0,19}", s))


def oid(s):
    return bool(re.fullmatch(r"[0-9a-f]{40}", s))


def git(root, *arguments):
    return subprocess.run(["git", "-C", str(root), *arguments],
                          check=True, capture_output=True, timeout=20).stdout


def gate(e):
    get = lambda k: e.get(k, "")
    return (
        get("GITHUB_REPOSITORY") == REPOSITORY and get("GITHUB_EVENT_NAME") == "workflow_dispatch"
        and get("GITHUB_REF") == "refs/heads/main" and get("GITHUB_RUN_ATTEMPT") == "1"
        and all(positive(get(k)) for k in ("GITHUB_RUN_ID", "GITHUB_RUN_NUMBER", "GITHUB_ACTOR_ID"))
        and get("APPROVED_RUN_NUMBER") == get("GITHUB_RUN_NUMBER")
        and get("APPROVED_OPERATOR") == get("GITHUB_ACTOR_ID")
        and oid(get("SOURCE_SHA")) and get("APPROVED_SOURCE") == get("SOURCE_SHA")
        and oid(get("CONTROL_SHA")) and get("APPROVED_CONTROL") == get("CONTROL_SHA") == get("GITHUB_SHA")
    )


def source(control, candidate):
    e = os.environ
    require(gate(e), "admission differs")
    for root, key in ((control, "CONTROL_SHA"), (candidate, "SOURCE_SHA")):
        require(git(root, "rev-parse", "HEAD").decode().strip() == e[key], "checkout differs")
        require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"), "dirty checkout")
    sha = e["SOURCE_SHA"]
    require(git(candidate, "rev-list", "-1", "--parents", sha).decode().split() == [sha, BASE],
            "not one direct child of fixed baseline")
    require(git(candidate, "rev-parse", BASE + "^{tree}").decode().strip() == BASE_TREE, "fixed tree differs")
    delta = git(candidate, "diff", "--name-status", "--no-renames", "-z", BASE, sha, "--").decode()
    fields = delta.rstrip("\0").split("\0")
    require(len(fields) == 2 * len(SCOPE), "wrong path inventory")
    require(dict(zip(fields[1::2], fields[::2])) == dict.fromkeys(SCOPE, "A"), "not exact new paths")
    for rel, want in SCOPE.items():
        p = candidate / rel
        require(p.resolve(strict=True) == p and stat.S_ISREG(p.lstat().st_mode), "non-ordinary source path")
        require(hashlib.sha256(p.read_bytes()).hexdigest() == want, "approved source bytes differ")
    for name in ("go.mod", "go.sum"):
        p = candidate / name
        require(p.resolve(strict=True) == p and p.read_bytes() == git(candidate, "show", BASE + ":" + name),
                "dependency pin bytes differ")
    print("WS503_SOURCE_ADMITTED fixed_added_paths=4")


def test_filter(label):
    return "^(" + "|".join(PARENTS[label]) + ")$"


def container(label, stage, image, bundle, run_id, value):
    h, c, n = value["HostConfig"], value["Config"], value["NetworkSettings"]
    status = value["State"]
    require(
        label in PARENTS and stage in {"created", "exited"}
        and status["Status"] == stage and not status["Running"]
        and (stage == "created" or status["ExitCode"] == 0)
        and value["Image"] == image and c["User"] == "65534:65534"
        and c["Entrypoint"] == ["/bundle/" + label + ".test"]
        and c["Cmd"] == ["-test.v=test2json", "-test.run=" + test_filter(label), "-test.count=1", "-test.timeout=40s"]
        and c["Labels"]["org.kome.ws503.run"] == run_id and c["Labels"]["org.kome.ws503.unit"] == label
        and h["NetworkMode"] == "none" and set(n["Networks"] or {}) <= {"none"}
        and not h["PortBindings"] and not h["PublishAllPorts"] and not any((n["Ports"] or {}).values())
        and not h["Privileged"] and h["ReadonlyRootfs"] and not h["Devices"] and not h["DeviceRequests"]
        and h["PidMode"] != "host" and h["IpcMode"] != "host"
        and h["CapDrop"] == ["ALL"] and not h["CapAdd"] and "no-new-privileges" in str(h["SecurityOpt"])
        and set(h["Tmpfs"] or {}) == {"/tmp"}
        and len([m for m in value["Mounts"] if m["Type"] == "bind"]) == 1
        and all(
            m["Type"] == "tmpfs" and m["Destination"] == "/tmp"
            or m["Type"] == "bind" and m["Destination"] == "/bundle" and m["Source"] == bundle and not m["RW"]
            for m in value["Mounts"]
        )
        and set(c["Env"] or []) == {"PATH=/usr/bin:/bin", "HOME=/tmp", "GOMAXPROCS=2", "TZ=UTC"}
        and len(c["Env"]) == 4,
        "isolated container evidence differs",
    )


def events(label, rows):
    names = set(PARENTS[label]) | set(CHILDREN[label])
    got = collections.Counter()
    aggregate = collections.Counter()
    for row in rows:
        require(row.get("Package") == label, "wrong package events")
        action, name = row.get("Action"), row.get("Test")
        if name:
            require(name in names, "unexpected executed test")
            if action in {"run", "pass", "fail", "skip"}:
                got[(name, action)] += 1
        elif action in {"start", "pass", "fail", "skip"}:
            aggregate[action] += 1
    expected = {(name, action): 1 for name in names for action in ("run", "pass")}
    require(got == expected and aggregate == {"start": 1, "pass": 1}, "nonexact result or skipped case")


def main():
    mode, *a = sys.argv[1:]
    if mode == "source":
        source(*(Path(v).resolve(strict=True) for v in a))
    elif mode == "filter":
        require(a[0] in PARENTS, "invalid test group")
        print(test_filter(a[0]))
    elif mode == "container":
        container(*a, json.load(sys.stdin))
    elif mode == "events":
        p = Path(a[1])
        require(p.stat().st_size <= 128 * 1024, "event receipt too large")
        with p.open(encoding="utf-8") as f:
            events(a[0], (json.loads(line) for line in f))
    else:
        raise SystemExit("WS503_BLOCKED unknown verifier operation")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        raise SystemExit("WS503_BLOCKED missing or malformed proof") from None
