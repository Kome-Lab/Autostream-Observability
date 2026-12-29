"""Fixed integrated-source, isolation and named result guards for WS5-03."""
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
MERGED_BASE = "a7a18af8d33b78e87fbdb48704164602720c5fab"
SOURCE = "bd196a2ce2d3fcad4589e29c12e3a6233afc2d21"
SOURCE_TREE = "7d6efaf319e70cc67d972c3b2bb2e983b9f3add5"
PRIOR_CI = "e035dfcf28782c8d88922f663e7734cea805550b"
PRIOR_CI_TREE = "9975d67d0b3404ce06fa5e67888b24b1cd2464b2"
CI_DELTA = {
    ".github/workflows/v3-ws503-incident.yml": "A",
    "scripts/ci/verify_ws503_integrated.py": "A",
    "scripts/ci/ws5-source-patches.json": "M",
}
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


def tree(root, ref):
    return git(root, "rev-parse", ref + "^{tree}").decode().strip()


def source(candidate):
    e = os.environ
    require(e.get("GITHUB_REPOSITORY") == REPOSITORY
            and e.get("GITHUB_RUN_ATTEMPT") == "1"
            and positive(e.get("GITHUB_RUN_ID", ""))
            and positive(e.get("GITHUB_RUN_NUMBER", ""))
            and positive(e.get("GITHUB_ACTOR_ID", "")), "natural admission differs")
    event, ref = e.get("GITHUB_EVENT_NAME"), e.get("GITHUB_REF", "")
    require((event == "push" and ref == "refs/heads/v3-dev")
            or (event == "pull_request" and re.fullmatch(r"refs/pull/[1-9][0-9]*/merge", ref)
                and e.get("GITHUB_BASE_REF") == "v3-dev"), "natural trigger differs")
    sha = git(candidate, "rev-parse", "HEAD").decode().strip()
    require(oid(sha) and sha == e.get("GITHUB_SHA"), "checkout differs")
    require(not git(candidate, "status", "--porcelain=v1", "--untracked-files=all"), "dirty checkout")
    require(tree(candidate, BASE) == BASE_TREE and tree(candidate, MERGED_BASE) == BASE_TREE,
            "fixed base tree differs")
    require(tree(candidate, SOURCE) == SOURCE_TREE
            and git(candidate, "rev-list", "-1", "--parents", SOURCE).decode().split() == [SOURCE, BASE],
            "signed source identity differs")
    require(tree(candidate, PRIOR_CI) == PRIOR_CI_TREE
            and git(candidate, "rev-list", "-1", "--parents", PRIOR_CI).decode().split()
                == [PRIOR_CI, SOURCE], "prior signed CI identity differs")
    parents = git(candidate, "rev-list", "-1", "--parents", sha).decode().split()
    require(len(parents) == 3 and parents[:2] == [sha, MERGED_BASE], "merge parent order differs")
    successor = parents[2]
    require(git(candidate, "rev-list", "-1", "--parents", successor).decode().split()
                == [successor, PRIOR_CI] and tree(candidate, successor) == tree(candidate, sha),
            "not exact one-child cleanup successor tree")
    revision = git(candidate, "diff", "--name-status", "--no-renames", "-z", PRIOR_CI, successor, "--").decode().rstrip("\0").split("\0")
    require(len(revision) == 2 * len(CI_DELTA)
            and dict(zip(revision[1::2], revision[::2])) == dict.fromkeys(CI_DELTA, "M"),
            "cleanup successor changed unrelated scope")
    event_path = Path(e.get("GITHUB_EVENT_PATH", "")).resolve(strict=True)
    require(event_path.is_file() and event_path.stat().st_size <= 1024 * 1024,
            "missing or oversized event")
    payload = json.loads(event_path.read_bytes())
    require(payload["repository"]["full_name"] == REPOSITORY, "event repository differs")
    if event == "pull_request":
        pr = payload["pull_request"]
        require(pr["base"]["sha"] == MERGED_BASE and pr["base"]["ref"] == "v3-dev"
                and pr["base"]["repo"]["full_name"] == REPOSITORY
                and pr["head"]["sha"] == successor
                and pr["head"]["ref"] == "diag/ws5-03-integrated-ci-r3"
                and pr["head"]["repo"]["full_name"] == REPOSITORY
                and payload["number"] == 13 and ref == "refs/pull/13/merge",
                "PR event base/head differs")
    else:
        require(payload["before"] == MERGED_BASE and payload["after"] == sha
                and payload["ref"] == "refs/heads/v3-dev" and payload["forced"] is False,
                "push event transition differs")
    git(candidate, "merge-base", "--is-ancestor", MERGED_BASE, sha)
    git(candidate, "merge-base", "--is-ancestor", SOURCE, sha)
    fields = git(candidate, "diff", "--name-status", "--no-renames", "-z", SOURCE, sha, "--").decode().rstrip("\0").split("\0")
    require(len(fields) == 2 * len(CI_DELTA)
            and dict(zip(fields[1::2], fields[::2])) == CI_DELTA,
            "nonexact successor inventory")
    for rel in sorted(set(CI_DELTA) | set(SCOPE)):
        row = git(candidate, "ls-tree", "-z", sha, "--", rel).decode().rstrip("\0")
        require(row.startswith("100644 blob ") and row.endswith("\t" + rel)
                and len(row.split("\t")) == 2 and oid(row.split("\t")[0].split()[2]),
                "nonordinary Git mode or path")
    for rel, want in SCOPE.items():
        p = candidate / rel
        require(p.resolve(strict=True) == p and stat.S_ISREG(p.lstat().st_mode)
                and hashlib.sha256(p.read_bytes()).hexdigest() == want,
                "approved source bytes differ")
    for rel in ("go.mod", "go.sum"):
        require((candidate / rel).read_bytes() == git(candidate, "show", SOURCE + ":" + rel),
                "dependency pin bytes differ")
    # The unchanged legacy verifier independently checks the complete B-to-HEAD
    # path/digest inventory. The original 17 added and 4 modified entries also
    # must remain equal to the signed SOURCE manifest, not merely a new manifest.
    manifest = "scripts/ci/ws5-source-patches.json"
    old = json.loads(git(candidate, "show", SOURCE + ":" + manifest))
    current = json.loads((candidate / manifest).read_bytes())
    require(set(current) == set(old) and current["schema"] == old["schema"]
            and current["baseline"] == old["baseline"] and current["patches"] == old["patches"]
            and all(current["new"].get(k) == v for k, v in old["new"].items())
            and set(current["new"]) == set(old["new"]) | set(SCOPE)
                | {k for k, v in CI_DELTA.items() if v == "A"}
            and all(current["new"].get(k) == v for k, v in SCOPE.items()),
            "original manifest or exact extension differs")
    print("WS503_SOURCE_ADMITTED fixed_added_paths=4 prior_manifest_preserved=yes")
    print("WS503_TESTED_COMMIT=" + sha)
    print("WS503_TESTED_TREE=" + tree(candidate, sha))


def test_filter(label):
    return "^(" + "|".join(PARENTS[label]) + ")$"


def container(label, stage, image, bundle, run_id, value):
    h, c, n = value["HostConfig"], value["Config"], value["NetworkSettings"]
    status = value["State"]
    require(
        label in PARENTS and stage in {"created", "exited"}
        and status["Status"] == stage and not status["Running"]
        and not status["OOMKilled"] and not status["Dead"] and not status["Error"]
        and (stage == "created" or status["ExitCode"] == 0)
        and value["Image"] == image and c["User"] == "65534:65534"
        and c["Entrypoint"] == ["/bundle/" + label + ".test"]
        and c["Cmd"] == ["-test.v=test2json", "-test.run=" + test_filter(label), "-test.count=1", "-test.timeout=40s"]
        and c["Labels"]["org.kome.ws503.run"] == run_id and c["Labels"]["org.kome.ws503.unit"] == label
        and h["NetworkMode"] == "none" and set(n["Networks"] or {}) <= {"none"}
        and not h["PortBindings"] and not h["PublishAllPorts"] and not any((n["Ports"] or {}).values())
        and not h["Privileged"] and h["ReadonlyRootfs"] and not h["Devices"] and not h["DeviceRequests"]
        and h["PidMode"] != "host" and h["IpcMode"] != "host"
        and h["CapDrop"] == ["ALL"] and not h["CapAdd"]
        and h["SecurityOpt"] in (["no-new-privileges"], ["no-new-privileges:true"])
        and h["PidsLimit"] == 128 and h["Memory"] == 256 * 1024**2 and h["NanoCpus"] == 10**9
        and h["LogConfig"] == {"Type": "local", "Config": {"max-size": "1m", "max-file": "1", "compress": "false"}}
        and set(h["Tmpfs"] or {}) == {"/tmp"}
        and set(h["Tmpfs"]["/tmp"].split(",")) == {"rw", "noexec", "nosuid", "nodev", "mode=1777", "size=16m"}
        and len(h["Tmpfs"]["/tmp"].split(",")) == 6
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
    print("WS503_CONTAINER " + label + " " + stage + " exact_isolation=PASS")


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
        require(len(a) == 1, "source path argument differs")
        source(Path(a[0]).resolve(strict=True))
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
