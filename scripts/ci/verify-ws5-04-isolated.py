"""WS5-04 reviewed source/admission and disposable fixture evidence guards."""
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

REPO = "Kome-Lab/Autostream-Observability"
WORKFLOW = REPO + "/.github/workflows/ws5-04-local-attempt-isolated.yml@refs/heads/main"
BASE = "14da2031a46c755c9201f94ac57a7a2a99f8d0b9"
BASE_TREE = "03fa15011a3b20ab2369940e29e84eda3588b394"
CANDIDATE_TREE = "b30ef83d5149a8b1e67d3318c38f4648619c297c"
FROZEN = {
    "internal/httpapi/remediation.go": ("M", 7927, "83ad83cb6aeabcbf350c2f90784ba3d5bead2f5d4518e2f873dae1660fb6a9e4"),
    "internal/httpapi/remediation_local_fixture.go": ("A", 2140, "2037e38d486ee4656b0375293750c16c9da353e6170fe6120d2b7d7f618e8390"),
    "internal/httpapi/remediation_local_fixture_test.go": ("A", 2438, "cb9976eb0f5f798130f2eb260841ef25575ac3077621435f01aacdcee11c912a"),
    "internal/remediation/local_attempt_fixture.go": ("A", 18305, "d8849eede425c04935b12b0d015d7f9c0099a0b2b96a702818a9fe672f926395"),
    "internal/remediation/local_attempt_fixture_test.go": ("A", 6009, "95137fb51512b607a340e41d124a4c059c9339a89bac61472ec39d928b3bb41c"),
    "internal/remediation/local_attempt_mariadb_fixture_test.go": ("A", 11889, "cba8fa2cd47d177bc2397ec95426b89585be3608ab1004f9975ecca2de5740bf"),
    "internal/remediation/testdata/ws504_fixture.sql": ("A", 519, "ca787a3a5f4838e5612b6ba637c9c381d15138251d77f042576d15aa016460e3"),
}
ORIGINAL = {
    "migrations/001_init.sql": "64df2de7896ce8774e83e6d2ea2d550fd580002f3a03256cbfe5f73cd17a37d7",
    "go.mod": "3045f79376a1048b0a0f2c51d49f3f1d4fa387e1c61513d4d6783b67a8dd44cb",
    "go.sum": "de79771bd6d8d5b52b728a2942ed235d90846119472af41b5bc898e9d220787c",
}
MODULES = {
    ("github.com/Kome-Lab/Autostream-Contracts", "v1.2.12-0.20260904044030-e96ac056e73e"):
        ("h1:RlkRkHWeN4KGSOSAzWKcvnj/fijvS8gch2x1wQouM9c=", "h1:sJPMVofBZcO4uZd1T/y/VkN6/pwN0PJNAQGzlXI+GN4="),
    ("github.com/Kome-Lab/Autostream-Contracts/v3lifecycle", "v0.0.0-20261115145906-d32ea3514b1c"):
        ("h1:HfswOPIR7VcFoko8a5LL0YqtRP1UGc6wfuFyggBOIXo=", "h1:4mdtG844J5jWEQgB78LBHQEjzbhK+qc0ACLS7+Vlmzw="),
}
PARENTS = {
    "local": "TestWS504FixtureMariaDBThreeLocalAndNoop",
    "concurrent": "TestWS504FixtureMariaDBConcurrentAttemptInspect",
    "dropped": "TestWS504FixtureMariaDBDroppedResponseAndConflict",
}
CHILDREN = ("refresh_service_status", "rerun_diagnostics", "clear_stale_warning", "restart_worker")
PACKAGE = "github.com/example/autostream-observability/internal/remediation"
IMAGE = "docker.io/library/mariadb@sha256:d36f18d65a0459510b8b0f643b226a6d299e3206486e2b64ff20754a6d291707"
TMPFS = {"/tmp", "/fixture", "/run/mysqld", "/var/lib/mysql"}
CAPS = {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"}


def require(ok, reason):
    if not ok:
        raise SystemExit("WS504_BLOCKED " + reason)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def oid(v):
    return bool(re.fullmatch(r"[0-9a-f]{40}", v))


def number(v):
    return bool(re.fullmatch(r"[1-9][0-9]{0,19}", v))


def git(root, *a):
    return subprocess.run(["git", "--no-optional-locks", "-C", str(root), *a],
                          check=True, capture_output=True, timeout=20).stdout


def ordinary(root, rel):
    p = root / rel
    require(p.resolve(strict=True) == p and stat.S_ISREG(p.lstat().st_mode),
            "not ordinary source path")
    return p.read_bytes()


def gate(e):
    get = lambda k: e.get(k, "")
    checks = {
        "repository": get("GITHUB_REPOSITORY") == REPO,
        "event": get("GITHUB_EVENT_NAME") == "workflow_dispatch",
        "ref": get("GITHUB_REF") == "refs/heads/main",
        "workflow_ref": get("GITHUB_WORKFLOW_REF") == WORKFLOW,
        "attempt": get("GITHUB_RUN_ATTEMPT") == "1",
        "actor_id": number(get("GITHUB_ACTOR_ID")) and get("APPROVED_OPERATOR_ID") == get("GITHUB_ACTOR_ID"),
        "run_number": number(get("GITHUB_RUN_NUMBER")) and get("APPROVED_RUN_NUMBER") == get("GITHUB_RUN_NUMBER"),
        "run_id": number(get("GITHUB_RUN_ID")),
        "source_sha": oid(get("SOURCE_SHA")) and get("APPROVED_SOURCE_SHA") == get("SOURCE_SHA"),
        "workflow_sha": oid(get("GITHUB_WORKFLOW_SHA")) and get("APPROVED_WORKFLOW_SHA") == get("GITHUB_WORKFLOW_SHA") == get("GITHUB_SHA"),
        "runner": get("RUNNER_ENVIRONMENT") == "github-hosted",
    }
    for label, ok in checks.items():
        require(ok, "admission gate=" + label)


def source(control, candidate):
    e = os.environ
    gate(e)
    for root, key in ((control, "GITHUB_WORKFLOW_SHA"), (candidate, "SOURCE_SHA")):
        require(git(root, "rev-parse", "HEAD").decode().strip() == e[key], "checkout differs")
        require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"), "dirty checkout")
        credential = subprocess.run(["git", "-C", str(root), "config", "--local", "--name-only", "--get-regexp", r"^http\..*extraheader$"], capture_output=True, timeout=20)
        require(credential.returncode == 1 and not credential.stdout, "unexpected persisted checkout header")
    sha = e["SOURCE_SHA"]
    header = git(candidate, "cat-file", "-p", sha).split(b"\n\n", 1)[0]
    require(b"\ngpgsig -----BEGIN PGP SIGNATURE-----\n" in header, "missing signed-source header (cryptographic verification separate before admission)")
    require(git(candidate, "rev-list", "-1", "--parents", sha).decode().split() == [sha, BASE],
            "not one direct child of fixed baseline")
    require(git(candidate, "rev-parse", BASE + "^{tree}").decode().strip() == BASE_TREE, "base tree differs")
    require(git(candidate, "rev-parse", sha + "^{tree}").decode().strip() == CANDIDATE_TREE, "source tree differs")
    delta = git(candidate, "diff", "--name-status", "--no-renames", "-z", BASE, sha, "--").decode()
    fields = delta.rstrip("\0").split("\0")
    require(len(fields) == 2 * len(FROZEN), "wrong path inventory")
    require(dict(zip(fields[1::2], fields[::2])) == {p: v[0] for p, v in FROZEN.items()},
            "wrong path/status")
    for rel, (_, size, want) in FROZEN.items():
        b = ordinary(candidate, rel)
        require(len(b) == size and digest(b) == want and b == git(candidate, "show", sha + ":" + rel),
                "reviewed source differs")
    for rel, want in ORIGINAL.items():
        b = ordinary(candidate, rel)
        require(digest(b) == want and b == git(candidate, "show", BASE + ":" + rel), "base dependency/schema differs")
    print("WS504_SOURCE_MATCHED paths=7 exact_parent_tree=yes unchanged_schema_and_module_pins=yes")


def extract_schema(root, out):
    b = ordinary(root, "migrations/001_init.sql")
    require(digest(b) == ORIGINAL["migrations/001_init.sql"], "fixed migration differs")
    matches = re.findall(rb"(?m)^CREATE TABLE IF NOT EXISTS remediation_actions \(\n(?:(?!^\);\n)[^\n]*\n)*^\);\n", b)
    require(len(matches) == 1, "exact remediation_actions statement missing")
    fixture = ordinary(root, "internal/remediation/testdata/ws504_fixture.sql")
    require(digest(fixture) == FROZEN["internal/remediation/testdata/ws504_fixture.sql"][2], "fixture schema differs")
    data = matches[0] + fixture
    require(not out.exists(), "schema path occupied")
    out.write_bytes(data)
    print("WS504_SCHEMA_FIXED migration_sha256=" + digest(b) + " statement_sha256=" + digest(matches[0]) +
          " fixture_sha256=" + digest(fixture) + " combined_sha256=" + digest(data))


def modules(path):
    raw = path.read_text(encoding="utf-8")
    require(len(raw) <= 32 * 1024, "module evidence oversized")
    decoder = json.JSONDecoder()
    found = {}
    while raw.strip():
        raw = raw.lstrip()
        row, end = decoder.raw_decode(raw)
        raw = raw[end:]
        key = (row.get("Path"), row.get("Version"))
        require(key in MODULES and key not in found and not row.get("Error") and row.get("Zip") and row.get("GoMod") and row.get("Dir"),
                "module acquisition proof differs")
        found[key] = (row.get("Sum"), row.get("GoModSum"))
    require(found == MODULES, "module checksums differ")
    print("WS504_MODULE_PINS_MATCHED root_and_lifecycle=2")


def _container_diagnostic(label, predicate):
    # Labels are fixed source literals; never print input values or exceptions.
    try:
        result = bool(predicate())
    except Exception:
        print("WS504_CONTAINER_CHECK " + label + " UNAVAILABLE", file=sys.stderr)
        raise
    print("WS504_CONTAINER_CHECK " + label + (" MATCH" if result else " MISMATCH"), file=sys.stderr)
    return result


def _container_require_all(checks):
    # Keep the original ordered, short-circuit admission decision. Any remaining
    # evaluations are diagnostics only, after denial is already irrevocable.
    pending = iter(checks)
    try:
        require(all(_container_diagnostic(label, test) for label, test in pending),
                "isolated container runtime evidence differs")
    finally:
        for label, test in pending:
            try:
                _container_diagnostic(label, test)
            except Exception:
                pass


def _cap_add_exact_form(raw):
    # Preserve the old set-construction failure path for malformed evidence.
    observed = set(raw)
    # Accept exactly one homogeneous spelling of the same five capabilities.
    # No normalization or diagnostic classification participates in admission.
    return (type(raw) is list and len(raw) == 5
            and all(type(v) is str for v in raw)
            and (observed == CAPS or observed == {"CAP_" + v for v in CAPS}))


def _cap_add_failure_class(h):
    # Diagnostic only. Never use the representation mapping for admission.
    if "CapAdd" not in h:
        return "UNAVAILABLE"
    raw = h["CapAdd"]
    if type(raw) is not list or any(type(v) is not str for v in raw):
        return "DUPLICATE_OR_TYPE"
    # Classify exact strings only. No case-folding, trimming or aliases.
    prefixed = {"CAP_" + v: v for v in CAPS}
    mapped = [prefixed.get(v, v) for v in raw]
    if len(set(raw)) != len(raw) or len(set(mapped)) != len(mapped):
        return "DUPLICATE_OR_TYPE"
    if len(mapped) != len(CAPS) or set(mapped) != CAPS:
        return "MISSING_OR_EXTRA"
    if all(v in CAPS for v in raw):
        return "BARE_EXACT_FIVE"
    if all(v in prefixed for v in raw):
        return "PREFIXED_EXACT_FIVE"
    return "MIXED_EXACT_FIVE"


def _report_cap_add_after_denial(h):
    # Called only after the original admission path has irrevocably denied.
    # The only output is one of the fixed enum literals, never raw proof.
    try:
        classification = _cap_add_failure_class(h)
    except Exception:
        classification = "UNAVAILABLE"
    try:
        print("WS504_CAP_ADD_CLASS " + classification, file=sys.stderr)
    except Exception:
        # A diagnostic sink failure must not replace or reverse the denial.
        pass


def container(image_path, case, bundle, run_id, state):
    # Malformed proof is always a hard failure, including malformed input
    # encountered before the predicate list can be evaluated.
    try:
        r = json.load(sys.stdin)
        images = json.loads(image_path.read_text(encoding="utf-8"))
    except Exception:
        print("WS504_CONTAINER_CHECK INPUT_JSON UNAVAILABLE", file=sys.stderr)
        raise SystemExit("WS504_BLOCKED missing or malformed proof") from None
    print("WS504_CONTAINER_CHECK INPUT_JSON MATCH", file=sys.stderr)
    try:
        require(_container_diagnostic("IMAGE_COUNT", lambda: len(images) == 1), "image metadata differs")
        i = images[0]
        h, c, n = r["HostConfig"], r["Config"], r["NetworkSettings"]
        status = r["State"]
        labels = c["Labels"]
        bindings = [m for m in r["Mounts"] if m["Type"] == "bind"]
    except Exception:
        print("WS504_CONTAINER_CHECK INPUT_STRUCTURE UNAVAILABLE", file=sys.stderr)
        raise SystemExit("WS504_BLOCKED missing or malformed proof") from None
    print("WS504_CONTAINER_CHECK INPUT_STRUCTURE MATCH", file=sys.stderr)
    try:
        _container_require_all((
            ("IMAGE_OS", lambda: i["Os"] == "linux"),
            ("IMAGE_ARCH", lambda: i["Architecture"] == "amd64"),
            ("IMAGE_DIGEST", lambda: any(d.endswith("@" + IMAGE.split("@")[1]) for d in i["RepoDigests"])),
            ("IMAGE_ID_FORMAT", lambda: re.fullmatch(r"sha256:[0-9a-f]{64}", i["Id"])),
            ("IMAGE_ID_MATCH", lambda: r["Image"] == i["Id"]),
            ("IMAGE_REF", lambda: c["Image"] == IMAGE),
            ("CASE", lambda: case in PARENTS),
            ("RUN_ID", lambda: number(run_id)),
            ("REQUESTED_STATE", lambda: state in {"created", "running"}),
            ("STATE_STATUS", lambda: status["Status"] == state),
            ("STATE_RUNNING", lambda: status["Running"] is (state == "running")),
            ("LABEL_RUN", lambda: labels["org.kome.ws504.run"] == run_id),
            ("LABEL_CASE", lambda: labels["org.kome.ws504.case"] == case),
            ("ENTRYPOINT", lambda: c["Entrypoint"] == ["/bin/bash"]),
            ("CMD", lambda: c["Cmd"] == ["/input/boot.sh", case]),
            ("ENV_MATCH", lambda: c["Env"] == i["Config"]["Env"]),
            ("ENV_NAMES", lambda: not any(re.search(r"(?i)(password|token|secret|dsn)", x.split("=", 1)[0]) for x in c["Env"])),
            ("NETWORK_MODE", lambda: h["NetworkMode"] == "none"),
            ("NETWORKS", lambda: set(n["Networks"] or {}) <= {"none"}),
            ("PORT_BINDINGS", lambda: not h["PortBindings"]),
            ("PUBLISH_PORTS", lambda: not h["PublishAllPorts"]),
            ("NETWORK_PORTS", lambda: not any((n["Ports"] or {}).values())),
            ("PRIVILEGED", lambda: not h["Privileged"]),
            ("READONLY_ROOT", lambda: h["ReadonlyRootfs"]),
            ("DEVICES", lambda: not h["Devices"]),
            ("DEVICE_REQUESTS", lambda: not h["DeviceRequests"]),
            ("PID_MODE", lambda: h["PidMode"] != "host"),
            ("IPC_MODE", lambda: h["IpcMode"] != "host"),
            ("TMPFS_PATHS", lambda: set(h["Tmpfs"]) == TMPFS),
            ("TMPFS_OPTIONS", lambda: all("noexec" in opt and "nosuid" in opt and "nodev" in opt for opt in h["Tmpfs"].values())),
            ("CAP_DROP", lambda: h["CapDrop"] == ["ALL"]),
            ("CAP_ADD", lambda: _cap_add_exact_form(h["CapAdd"])),
            ("SECURITY_OPT", lambda: "no-new-privileges" in str(h["SecurityOpt"])),
            ("PIDS_LIMIT", lambda: h["PidsLimit"] == 128),
            ("MEMORY", lambda: h["Memory"] == 2 * 1024**3),
            ("NANO_CPUS", lambda: h["NanoCpus"] == 10**9),
            ("BIND_COUNT", lambda: len(bindings) == 1),
            ("BIND_DEST", lambda: bindings[0]["Destination"] == "/input"),
            ("BIND_SOURCE", lambda: bindings[0]["Source"] == bundle),
            ("BIND_READONLY", lambda: bindings[0]["RW"] is False),
            ("MOUNT_TYPES_DESTS", lambda: all(m["Type"] in {"bind", "tmpfs"} and (m["Type"] != "tmpfs" or m["Destination"] in TMPFS) for m in r["Mounts"])),
        ))
    except SystemExit:
        _report_cap_add_after_denial(h)
        raise
    except Exception:
        _report_cap_add_after_denial(h)
        # Do not expose input-derived traceback contents. The original guard
        # also denied all exceptions; malformed input remains a nonzero exit.
        raise SystemExit("WS504_BLOCKED missing or malformed proof") from None
    print("WS504_CONTAINER_MATCHED case=" + case + " state=" + state + " network=none socket_only=yes")


def names(case):
    require(case in PARENTS, "unknown case")
    parent = PARENTS[case]
    return {parent} | ({parent + "/" + n for n in CHILDREN} if case == "local" else set())


def normalized_raw(raw):
    # Go test -v=test2json emits ^V at framing lines; Go test2json removes
    # those markers and consumes === NAME lines (attribution only).
    result = []
    for line in raw.splitlines(keepends=True):
        if line.startswith(b"\x16"):
            line = line[1:]
            if line.startswith(b"=== NAME ") or line == b"=== NAME\n":
                continue
        require(b"\x16" not in line, "unexpected raw framing")
        result.append(line)
    return b"".join(result)


def events(case, raw, data, emit=True):
    wanted = names(case)
    require(0 < len(raw) <= 128 * 1024 and 0 < len(data) <= 256 * 1024, "test evidence size")
    got = collections.Counter()
    seen = []
    output = []
    started = False
    ended = False
    for line in data.decode("utf-8").splitlines():
        row = json.loads(line)
        require(isinstance(row, dict) and row.get("Package") == PACKAGE and not ended, "wrong package or event after terminal")
        act, name = row.get("Action"), row.get("Test")
        if not started:
            require(act == "start" and name is None, "package start missing")
            started = True
            continue
        if act == "output":
            require(isinstance(row.get("Output"), str) and (name is None or name in wanted and got[name, "run"] == 1),
                    "unexpected output attribution")
            output.append(row["Output"])
        elif name is None:
            require(act == "pass" and all(got[n, "pass"] == 1 for n in wanted), "wrong package terminal")
            ended = True
        else:
            require(name in wanted and act in {"run", "pass"}, "unknown, skipped, failed or unsupported test event")
            require(got[name, act] == 0 and (act == "run" or got[name, "run"] == 1), "duplicate or unordered test event")
            if "/" in name:
                require(got[PARENTS[case], "run"] == 1 and got[PARENTS[case], "pass"] == 0, "child outside parent")
            if name == PARENTS[case] and act == "pass":
                require(all(got[n, "pass"] == 1 for n in wanted if n != name), "parent ended before child")
            got[name, act] += 1
            seen.append((name, act))
    require(started and ended and got == collections.Counter({(n, a): 1 for n in wanted for a in ("run", "pass")}),
            "nonexact named test result")
    require("".join(output).encode("utf-8") == normalized_raw(raw), "raw/converted output differs")
    if emit:
        print("WS504_EVENTS case=" + case + " named=" + str(len(wanted)) + " raw_sha256=" + digest(raw) +
              " json_sha256=" + digest(data) + " raw_conversion=matched")
        for n, a in seen:
            print("WS504_EVENT case=" + case + " action=" + a + " test=" + n)


def main():
    mode, *a = sys.argv[1:]
    if mode == "source" and len(a) == 2:
        source(*(Path(v).resolve(strict=True) for v in a))
    elif mode == "schema" and len(a) == 2:
        extract_schema(Path(a[0]).resolve(strict=True), Path(a[1]))
    elif mode == "modules" and len(a) == 1:
        modules(Path(a[0]))
    elif mode == "filter" and len(a) == 1:
        require(a[0] in PARENTS, "unknown case")
        print("^" + PARENTS[a[0]] + "$")
    elif mode == "container" and len(a) == 5:
        container(Path(a[0]), *a[1:])
    elif mode == "events" and len(a) == 3:
        events(a[0], Path(a[1]).read_bytes(), Path(a[2]).read_bytes())
    else:
        raise SystemExit("WS504_BLOCKED unknown verifier operation")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        raise SystemExit("WS504_BLOCKED missing or malformed proof") from None
