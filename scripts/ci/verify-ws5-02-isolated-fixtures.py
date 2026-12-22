"""Checks for the manual-only WS5-02 fixture job; do not run the fixture here."""
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

REPOSITORY = "Kome-Lab/Autostream-Observability"
BASE = "14da2031a46c755c9201f94ac57a7a2a99f8d0b9"
PARENT = "TestWS502ChannelTestMariaDBFixture"
CASES = ("accept", "revoked", "concurrent", "ack-lost", "result-not-written", "reopen")
FROZEN = {
    "internal/httpapi/notification_channel_test_effect_mariadb_test.go": ("A", "4f676d070e3022d011e64be0f7cba82a273b6b6db700b6d241d5e7bc00926c1f"),
    "internal/httpapi/notification_channels.go": ("M", "8ae3060baf6fa8b1eb462477583a6d1da9c1abdbad11480faedd648c9283298f"),
    "internal/httpapi/notification_lifecycle.go": ("M", "33152deef99417a1f52513f7fcf6034fedbdc781f162faf4359ee7d33ebc6b97"),
    "internal/httpapi/testdata/ws5-02-mariadb-fixture.sql": ("A", "8ed3ac51f47ffe490a146a674000a7c7cfee7f44542ba5357f9e4770f263d604"),
    "internal/notifications/effect_mariadb_journal.go": ("A", "7c0accf17088aa0b3f61b7cb41cbc922bffad185d1d715b459eafd15ea17b0a9"),
}
TMPFS = {"/tmp", "/fixture", "/var/lib/mysql", "/run/mysqld"}


def require(condition, reason):
    if not condition:
        raise SystemExit("WS502_BLOCKED " + reason)


def env(key):
    return os.environ.get(key, "")


def oid(value):
    return bool(re.fullmatch("[0-9a-f]{40}", value))


def number(value):
    return bool(re.fullmatch("[1-9][0-9]{0,19}", value))


def git(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True, capture_output=True, timeout=15,
    ).stdout


def gate(config):
    return (
        config.get("GITHUB_REPOSITORY") == REPOSITORY
        and config.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
        and config.get("GITHUB_REF") == "refs/heads/main"
        and config.get("GITHUB_RUN_ATTEMPT") == "1"
        and all(number(config.get(field, "")) for field in (
            "GITHUB_RUN_ID", "GITHUB_RUN_NUMBER", "GITHUB_ACTOR_ID",
        ))
        and config.get("APPROVED_RUN_NUMBER") == config.get("GITHUB_RUN_NUMBER")
        and config.get("APPROVED_OPERATOR_ID") == config.get("GITHUB_ACTOR_ID")
        and oid(config.get("SOURCE_SHA", ""))
        and oid(config.get("CONTROL_SHA", ""))
        and config.get("APPROVED_SOURCE_SHA") == config.get("SOURCE_SHA")
        and config.get("APPROVED_WORKFLOW_SHA") == config.get("CONTROL_SHA")
        and config.get("GITHUB_SHA") == config.get("CONTROL_SHA")
    )


def admission(root):
    require(gate(os.environ), "manual admission")
    require(git(root, "rev-parse", "HEAD").decode().strip() == env("CONTROL_SHA"),
            "wrong control checkout")
    require(not git(root, "status", "--porcelain", "--untracked-files=all"),
            "control checkout is not clean")
    print("WS502_ADMISSION_MATCHED")


def source(root):
    sha = env("SOURCE_SHA")
    require(oid(sha) and git(root, "rev-parse", "HEAD").decode().strip() == sha,
            "wrong reviewed source")
    require(git(root, "rev-list", "-1", "--parents", "HEAD").decode().split() == [sha, BASE],
            "source is not one direct child of the frozen baseline")
    require(not git(root, "status", "--porcelain", "--untracked-files=all"),
            "source checkout is not clean")
    raw = git(root, "diff", "--name-status", "--no-renames", "-z", BASE, sha, "--").decode()
    columns = raw.rstrip("\0").split("\0")
    require(len(columns) == 2 * len(FROZEN), "source path inventory differs")
    actual = dict(zip(columns[1::2], columns[::2]))
    require(actual == {p: spec[0] for p, spec in FROZEN.items()}, "source path/status differs")
    for name, (_, digest) in FROZEN.items():
        path = root / name
        require(path.is_file() and path.resolve() == path, "source path not an ordinary input")
        require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, "source raw digest differs")
    print("WS502_SOURCE_MATCHED paths=5")


def container(image, case, bundle, run_id, state):
    r = json.load(sys.stdin)
    h, c, n = r["HostConfig"], r["Config"], r["NetworkSettings"]
    labels = c["Labels"]
    bindings = [m for m in r["Mounts"] if m["Type"] == "bind"]
    require(
        r["Image"] == image and state in {"created", "running"}
        and r["State"]["Status"] == state and r["State"]["Running"] is (state == "running")
        and labels["org.kome.ws502.run"] == run_id and labels["org.kome.ws502.case"] == case
        and not h["Privileged"] and h["ReadonlyRootfs"]
        and h["NetworkMode"] == "none" and set(n["Networks"] or {}) <= {"none"}
        and not h["PortBindings"] and not h["PublishAllPorts"]
        and not any((n["Ports"] or {}).values())
        and set(h["Tmpfs"]) == TMPFS
        and h["CapDrop"] == ["ALL"] and "no-new-privileges" in str(h["SecurityOpt"])
        and len(bindings) == 1 and bindings[0]["Destination"] == "/input"
        and bindings[0]["Source"] == bundle and bindings[0]["RW"] is False
        and all(m["Type"] in {"bind", "tmpfs"} for m in r["Mounts"])
        and not h["Devices"] and not h["DeviceRequests"]
        and h["PidMode"] != "host" and h["IpcMode"] != "host",
        "isolated container runtime evidence differs",
    )


def events(case, path):
    require(case in CASES, "unlisted contrast")
    target = PARENT + "/" + case
    allowed = {PARENT, target}
    observed = collections.Counter()
    aggregate = collections.Counter()
    require(path.stat().st_size <= 128 * 1024, "event log exceeds cap")
    with path.open(encoding="utf-8") as source_file:
        for line in source_file:
            row = json.loads(line)
            act, test = row.get("Action"), row.get("Test")
            if test:
                require(test in allowed, "unexpected test event")
                if act in {"run", "pass", "skip", "fail"}:
                    observed[(test, act)] += 1
            elif act in {"pass", "fail", "skip"}:
                aggregate[act] += 1
    expected = collections.Counter({(name, act): 1 for name in allowed for act in ("run", "pass")})
    require(observed == expected and aggregate == {"pass": 1}, "test inventory not exactly one PASS")


def main():
    cmd, *a = sys.argv[1:]
    if cmd == "admission":
        admission(Path(a[0]).resolve(strict=True))
    elif cmd == "source":
        source(Path(a[0]).resolve(strict=True))
    elif cmd == "container":
        container(*a)
    elif cmd == "events":
        events(a[0], Path(a[1]))
    else:
        raise SystemExit("WS502_BLOCKED unknown verifier mode")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        # Do not echo input paths, SQL, raw fixture or environment information.
        raise SystemExit("WS502_BLOCKED verifier input/metadata unavailable") from None
