"""Fixed integrated-source, isolation and named result guards for WS5-02."""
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
BASE = "07d177e69a7c0469791bffc75bc4d24f7aeb9715"
BASE_TREE = "dae8b96cf83607ab21034bc7d4df388674729ee5"
ORIGINAL = "14da2031a46c755c9201f94ac57a7a2a99f8d0b9"
SOURCE = "f9dcb780d8c68f201b9f3680020fdc2ea7598217"
SOURCE_TREE = "d45ed58598cb96dc9825184d43fa1249511cc3f0"
TOPIC = "diag/ws5-02-integrated-ci-r1"
MANIFEST = "scripts/ci/ws5-source-patches.json"
LIFECYCLE = "internal/httpapi/notification_lifecycle.go"
CHANNELS = "internal/httpapi/notification_channels.go"
DB_TEST = "internal/httpapi/notification_channel_test_effect_mariadb_test.go"
COMPAT = "internal/httpapi/notification_channel_test_effect_compat_test.go"
DB_TEST_SHA = "4f676d070e3022d011e64be0f7cba82a273b6b6db700b6d241d5e7bc00926c1f"
DB_TAG = b"//go:build ws502_mariadb_fixture\n\n"
COMPAT_PREFIX = "//go:build !ws502_mariadb_fixture\n\npackage httpapi\n\nimport (\n\t\"context\"\n\t\"net/http\"\n\t\"net/http/httptest\"\n\t\"testing\"\n\n\t\"github.com/example/autostream-observability/internal/auth\"\n\t\"github.com/example/autostream-observability/internal/notifications\"\n\t\"github.com/example/autostream-observability/internal/store\"\n)\n\n".encode("ascii")
CI_DELTA = {".github/workflows/v3-ws502-channel-test.yml": "A",
            "scripts/ci/verify_ws502_integrated.py": "A", MANIFEST: "M"}
PRODUCT = {
    "internal/httpapi/notification_channels.go": "8ae3060baf6fa8b1eb462477583a6d1da9c1abdbad11480faedd648c9283298f",
    "internal/httpapi/notification_lifecycle.go": "33152deef99417a1f52513f7fcf6034fedbdc781f162faf4359ee7d33ebc6b97",
    "internal/httpapi/testdata/ws5-02-mariadb-fixture.sql": "8ed3ac51f47ffe490a146a674000a7c7cfee7f44542ba5357f9e4770f263d604",
    "internal/notifications/effect_mariadb_journal.go": "7c0accf17088aa0b3f61b7cb41cbc922bffad185d1d715b459eafd15ea17b0a9"
}
PRODUCT_DELTA = {p: ("M" if p in (CHANNELS, LIFECYCLE) else "A") for p in PRODUCT}
SOURCE_DELTA = PRODUCT_DELTA | {DB_TEST: "A"}
CANDIDATE_DELTA = SOURCE_DELTA | {COMPAT: "A"} | CI_DELTA
PARENTS = {"httpapi": ("TestWS502ExplicitChannelTestWithoutFixtureDoesNotFallback",)}
CHILDREN = {"httpapi": ()}


def require(ok, reason):
    if not ok:
        raise SystemExit("WS502_BLOCKED " + reason)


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
            and delta(candidate, ORIGINAL, SOURCE) == SOURCE_DELTA, "fixed source identity differs")
    parents = git(candidate, "rev-list", "-1", "--parents", sha).decode().split()
    require(len(parents)==3 and parents[:2] == [sha, BASE], "merge parent order differs")
    successor = parents[2]
    require(git(candidate, "rev-list", "-1", "--parents", successor).decode().split() == [successor, BASE]
            and tree(candidate, successor) == tree(candidate, sha), "candidate not direct child of Z")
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
    require(delta(candidate, BASE, sha) == CANDIDATE_DELTA, "nonexact successor inventory")
    for rel in sorted(CANDIDATE_DELTA):
        row = git(candidate, "ls-tree", "-z", sha, "--", rel).decode().rstrip("\x00")
        require(row.startswith("100644 blob ") and row.endswith("\t" + rel)
                and len(row.split("\t")) == 2 and oid(row.split("\t")[0].split()[2]), "nonordinary Git mode or path")
        p = candidate / rel
        require(p.resolve(strict=True) == p and stat.S_ISREG(p.lstat().st_mode)
                and p.read_bytes() == git(candidate, "show", sha + ":" + rel), "working bytes differ")
    for rel, want in PRODUCT.items():
        b = (candidate / rel).read_bytes()
        require(hashlib.sha256(b).hexdigest() == want and b == git(candidate, "show", SOURCE + ":" + rel), "fixed WS502 product differs")
    for rel in (CHANNELS, LIFECYCLE):
        require(git(candidate, "show", BASE + ":" + rel) == git(candidate, "show", ORIGINAL + ":" + rel),
                "fixed overlap preimage differs")
    historical = git(candidate, "show", SOURCE + ":" + DB_TEST)
    require(hashlib.sha256(historical).hexdigest() == DB_TEST_SHA
            and len(historical.splitlines()) == 334 and historical.endswith(b"\n")
            and (candidate / DB_TEST).read_bytes() == DB_TAG + historical,
            "historic DB oracle differs")
    lines = historical.splitlines(keepends=True)
    expected_compat = COMPAT_PREFIX + b"".join(lines[23:25]) + b"".join(lines[39:62])
    require((candidate / COMPAT).read_bytes() == expected_compat, "complementary default oracle differs")
    for rel in ("go.mod", "go.sum", "migrations/001_init.sql"):
        require((candidate / rel).read_bytes() == git(candidate, "show", BASE + ":" + rel), "fixed pins/schema differ")
    old = json.loads(git(candidate, "show", BASE + ":" + MANIFEST))
    current = json.loads((candidate / MANIFEST).read_bytes())
    adds = {p for p,v in CANDIDATE_DELTA.items() if v == "A"}
    require(set(current) == set(old) and current["schema"] == old["schema"] and current["baseline"] == old["baseline"]
            and len(old["new"]) == 31 and len(old["patches"]) == 5
            and all(current["new"].get(k) == v for k,v in old["new"].items() if k != LIFECYCLE)
            and current["new"].get(LIFECYCLE) == PRODUCT[LIFECYCLE]
            and set(current["new"]) == set(old["new"]) | adds
            and all(current["patches"].get(k) == v for k,v in old["patches"].items())
            and set(current["patches"]) == set(old["patches"]) | {CHANNELS}, "old manifest or exact extension differs")
    print("WS502_SOURCE_ADMITTED product_paths=4 historic_oracle_suffix_exact=yes default_oracle_exact=yes")
    print("WS502_TESTED_COMMIT=" + sha)
    print("WS502_TESTED_TREE=" + tree(candidate, sha))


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
        and c["Labels"]["org.kome.ws502.run"] == run_id and c["Labels"]["org.kome.ws502.unit"] == label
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
    print("WS502_CONTAINER " + label + " " + stage + " exact_isolation=PASS")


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
        raise SystemExit("WS502_BLOCKED unknown verifier operation")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        raise SystemExit("WS502_BLOCKED missing or malformed proof") from None
