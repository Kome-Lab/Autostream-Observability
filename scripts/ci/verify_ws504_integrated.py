"""Fixed integrated-source, isolation and named result guards for WS5-04."""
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
BASE = "251fec986b30d44430dafd0c27697c39f6a9b0a1"
BASE_TREE = "b01e8960308d232541bd8410db5bbdfccffb9aa3"
ORIGINAL = "14da2031a46c755c9201f94ac57a7a2a99f8d0b9"
SOURCE = "9a9676163bff34b2b2741977291a6e95f1b3b1e3"
SOURCE_TREE = "b30ef83d5149a8b1e67d3318c38f4648619c297c"
TOPIC = "diag/ws5-04-integrated-ci-r1"
MANIFEST = "scripts/ci/ws5-source-patches.json"
CI_DELTA = {".github/workflows/v3-ws504-local-attempt.yml": "A",
            "scripts/ci/verify_ws504_integrated.py": "A", MANIFEST: "M"}
SCOPE = {
    "internal/httpapi/remediation.go": "83ad83cb6aeabcbf350c2f90784ba3d5bead2f5d4518e2f873dae1660fb6a9e4",
    "internal/httpapi/remediation_local_fixture.go": "2037e38d486ee4656b0375293750c16c9da353e6170fe6120d2b7d7f618e8390",
    "internal/httpapi/remediation_local_fixture_test.go": "cb9976eb0f5f798130f2eb260841ef25575ac3077621435f01aacdcee11c912a",
    "internal/remediation/local_attempt_fixture.go": "d8849eede425c04935b12b0d015d7f9c0099a0b2b96a702818a9fe672f926395",
    "internal/remediation/local_attempt_fixture_test.go": "95137fb51512b607a340e41d124a4c059c9339a89bac61472ec39d928b3bb41c",
    "internal/remediation/local_attempt_mariadb_fixture_test.go": "cba8fa2cd47d177bc2397ec95426b89585be3608ab1004f9975ecca2de5740bf",
    "internal/remediation/testdata/ws504_fixture.sql": "ca787a3a5f4838e5612b6ba637c9c381d15138251d77f042576d15aa016460e3"
}
PRODUCT_DELTA = {p: ("M" if p == "internal/httpapi/remediation.go" else "A") for p in SCOPE}
PARENTS = {
    "httpapi": ("TestWS504FixturePrivateHTTPBoundary",),
    "remediation": ("TestWS504FixtureLocalPlanThreeActions", "TestWS504FixtureLocalPlanApprovalAndNoop", "TestWS504FixtureLocalPlanNegative", "TestWS504FixtureAttemptImmutableDigest", "TestWS504FixtureStoredOutcomeCanonical",),
}
CHILDREN = {
    "httpapi": ("TestWS504FixturePrivateHTTPBoundary/approve", "TestWS504FixturePrivateHTTPBoundary/execute", "TestWS504FixturePrivateHTTPBoundary/conflict", "TestWS504FixturePrivateHTTPBoundary/unknown", "TestWS504FixturePrivateHTTPBoundary/wrong-id", "TestWS504FixturePrivateHTTPBoundary/wrong-operation", "TestWS504FixturePrivateHTTPBoundary/unauthorized",),
    "remediation": ("TestWS504FixtureLocalPlanThreeActions/refresh_service_status", "TestWS504FixtureLocalPlanThreeActions/rerun_diagnostics", "TestWS504FixtureLocalPlanThreeActions/clear_stale_warning", "TestWS504FixtureLocalPlanNegative/stale-revision", "TestWS504FixtureLocalPlanNegative/stale-fence", "TestWS504FixtureLocalPlanNegative/wrong-incident", "TestWS504FixtureLocalPlanNegative/wrong-status", "TestWS504FixtureLocalPlanNegative/suggest-only", "TestWS504FixtureLocalPlanNegative/disabled", "TestWS504FixtureLocalPlanNegative/manual-approval", "TestWS504FixtureLocalPlanNegative/dangerous", "TestWS504FixtureLocalPlanNegative/unknown-action", "TestWS504FixtureLocalPlanNegative/external-retry", "TestWS504FixtureLocalPlanNegative/terminal", "TestWS504FixtureStoredOutcomeCanonical/duplicate-key", "TestWS504FixtureStoredOutcomeCanonical/missing-top", "TestWS504FixtureStoredOutcomeCanonical/null-bool", "TestWS504FixtureStoredOutcomeCanonical/noncanonical-whitespace", "TestWS504FixtureStoredOutcomeCanonical/missing-state",),
}


def require(ok, reason):
    if not ok:
        raise SystemExit("WS504_BLOCKED " + reason)


def positive(s):
    return bool(re.fullmatch(r"[1-9][0-9]{0,19}", s))


def oid(s):
    return bool(re.fullmatch(r"[0-9a-f]{40}", s))


def git(root, *arguments):
    return subprocess.run(["git", "-C", str(root), *arguments],
                          check=True, capture_output=True, timeout=20).stdout


def tree(root, ref):
    return git(root, "rev-parse", ref + "^{tree}").decode().strip()


def delta(root, base, head):
    fields = git(root, "diff", "--name-status", "--no-renames", "-z", base, head, "--").decode().rstrip("\x00").split("\x00")
    require(len(fields) % 2 == 0 and len(set(fields[1::2])) == len(fields)//2, "invalid delta")
    return dict(zip(fields[1::2], fields[::2]))


def source(candidate):
    e = os.environ
    require(e.get("GITHUB_REPOSITORY") == REPOSITORY
            and e.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and e.get("GITHUB_RUN_ATTEMPT") == "1"
            and all(positive(e.get(k, "")) for k in ("GITHUB_RUN_ID","GITHUB_RUN_NUMBER","GITHUB_ACTOR_ID")), "natural admission differs")
    sha = git(candidate, "rev-parse", "HEAD").decode().strip()
    require(oid(sha) and sha == e.get("GITHUB_SHA"), "checkout differs")
    require(not git(candidate, "status", "--porcelain=v1", "--untracked-files=all"), "dirty checkout")
    require(tree(candidate, BASE) == BASE_TREE and tree(candidate, SOURCE) == SOURCE_TREE
            and git(candidate, "rev-list", "-1", "--parents", SOURCE).decode().split() == [SOURCE, ORIGINAL]
            and delta(candidate, ORIGINAL, SOURCE) == PRODUCT_DELTA, "fixed source identity differs")
    parents = git(candidate, "rev-list", "-1", "--parents", sha).decode().split()
    require(len(parents)==3 and parents[:2] == [sha, BASE], "merge parent order differs")
    successor = parents[2]
    require(git(candidate, "rev-list", "-1", "--parents", successor).decode().split() == [successor, BASE]
            and tree(candidate, successor) == tree(candidate, sha), "candidate not direct child of N")
    require(b"\ngpgsig -----BEGIN PGP SIGNATURE-----\n" in git(candidate, "cat-file", "-p", successor).split(b"\n\n",1)[0],
            "signed candidate header missing (actual signature independently verified before publication)")
    event_path = Path(e.get("GITHUB_EVENT_PATH", "")).resolve(strict=True)
    require(event_path.is_file() and event_path.stat().st_size <= 1024 * 1024, "missing or oversized event")
    payload = json.loads(event_path.read_bytes())
    require(payload["repository"]["full_name"] == REPOSITORY, "event repository differs")
    if e.get("GITHUB_EVENT_NAME") == "pull_request":
        pr = payload["pull_request"]
        require(pr["base"]["sha"] == BASE and pr["base"]["ref"] == "v3-dev"
                and pr["base"]["repo"]["full_name"] == REPOSITORY
                and pr["head"]["sha"] == successor and pr["head"]["ref"] == TOPIC
                and pr["head"]["repo"]["full_name"] == REPOSITORY
                and e.get("GITHUB_REF") == "refs/pull/" + str(payload["number"]) + "/merge", "PR event differs")
    else:
        require(e.get("GITHUB_EVENT_NAME") == "push" and e.get("GITHUB_REF") == "refs/heads/v3-dev"
                and payload["before"] == BASE and payload["after"] == sha
                and payload["ref"] == "refs/heads/v3-dev" and payload["forced"] is False, "push transition differs")
    require(delta(candidate, BASE, sha) == PRODUCT_DELTA | CI_DELTA, "nonexact successor inventory")
    for rel in sorted(set(CI_DELTA) | set(SCOPE)):
        row = git(candidate, "ls-tree", "-z", sha, "--", rel).decode().rstrip("\x00")
        require(row.startswith("100644 blob ") and row.endswith("\t" + rel)
                and len(row.split("\t")) == 2 and oid(row.split("\t")[0].split()[2]), "nonordinary Git mode or path")
        p = candidate / rel
        require(p.resolve(strict=True) == p and stat.S_ISREG(p.lstat().st_mode)
                and p.read_bytes() == git(candidate, "show", sha + ":" + rel), "working bytes differ")
    for rel, want in SCOPE.items():
        b = (candidate / rel).read_bytes()
        require(hashlib.sha256(b).hexdigest() == want and b == git(candidate, "show", SOURCE + ":" + rel), "fixed WS504 source differs")
    for rel in ("go.mod", "go.sum", "migrations/001_init.sql"):
        require((candidate / rel).read_bytes() == git(candidate, "show", BASE + ":" + rel), "fixed pins/schema differ")
    old = json.loads(git(candidate, "show", BASE + ":" + MANIFEST))
    current = json.loads((candidate / MANIFEST).read_bytes())
    adds = {p for p,v in (PRODUCT_DELTA | CI_DELTA).items() if v == "A"}
    require(set(current) == set(old) and current["schema"] == old["schema"] and current["baseline"] == old["baseline"]
            and all(current["new"].get(k) == v for k,v in old["new"].items())
            and set(current["new"]) == set(old["new"]) | adds
            and all(current["patches"].get(k) == v for k,v in old["patches"].items())
            and set(current["patches"]) == set(old["patches"]) | {"internal/httpapi/remediation.go"}, "old manifest or exact extension differs")
    print("WS504_SOURCE_ADMITTED paths=7 fixed_N_preserved=yes")
    print("WS504_TESTED_COMMIT=" + sha)
    print("WS504_TESTED_TREE=" + tree(candidate, sha))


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
        and c["Labels"]["org.kome.ws504.run"] == run_id and c["Labels"]["org.kome.ws504.unit"] == label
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
    print("WS504_CONTAINER " + label + " " + stage + " exact_isolation=PASS")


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
        raise SystemExit("WS504_BLOCKED unknown verifier operation")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        raise SystemExit("WS504_BLOCKED missing or malformed proof") from None
