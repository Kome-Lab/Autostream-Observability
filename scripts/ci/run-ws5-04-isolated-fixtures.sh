#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C

stage=ACQUIRE
blocked() { printf 'WS504_BLOCKED stage=%s reason=%s\n' "$stage" "$1" >&2; exit 1; }
begin() { stage=$1; printf 'WS504_STAGE stage=%s status=BEGIN\n' "$stage"; }
ok() { printf 'WS504_STAGE stage=%s status=OK\n' "$stage"; }

readonly image='docker.io/library/mariadb@sha256:d36f18d65a0459510b8b0f643b226a6d299e3206486e2b64ff20754a6d291707'
readonly -a cases=(local concurrent dropped)
[[ $# == 1 && -n ${RUNNER_TEMP:-} && ${GITHUB_RUN_ID:-} =~ ^[1-9][0-9]{0,19}$ &&
   ${RUNNER_ENVIRONMENT:-} == github-hosted && -S /var/run/docker.sock && ! -L /var/run/docker.sock ]] || blocked arguments
source_root=$(realpath -e -- "$1")
controls=$(dirname "$(realpath -e -- "$0")")
verifier="$controls/verify-ws5-04-isolated.py"
work=$(mktemp -d -- "$RUNNER_TEMP/ws504-job.XXXXXXXX")
readonly work
input="$work/input"
readonly input
name='' case_name='' current_id='' disposed=0 completed=0
cleanup_case() {
  [[ -n $name ]] || return 0
  local seen labels
  seen=$(docker container ls -aq --no-trunc --filter "name=^/$name$") || return 1
  if [[ -n $seen ]]; then
    [[ $seen =~ ^[a-f0-9]{64}$ && ( -z $current_id || $seen == "$current_id" ) ]] || return 1
    labels=$(docker container inspect --format '{{index .Config.Labels "org.kome.ws504.run"}}/{{index .Config.Labels "org.kome.ws504.case"}}' "$seen") || return 1
    [[ $labels == "$GITHUB_RUN_ID/$case_name" ]] || return 1
    docker container rm --force --volumes "$seen" >/dev/null || return 1
  fi
  seen=$(docker container ls -aq --no-trunc --filter "name=^/$name$") || return 1
  [[ -z $seen ]] || return 1
  name='' case_name='' current_id=''
}
cleanup_work() {
  [[ $work == "$RUNNER_TEMP"/ws504-job.* && -d $work && ! -L $work &&
     -O $work && $(realpath -e -- "$work") == "$work" ]] || return 1
  local modcache="$work/modules"
  [[ ! -L $modcache ]] || return 1
  if [[ -e $modcache ]]; then
    [[ -d $modcache && -O $modcache && $(realpath -e -- "$modcache") == "$modcache" ]] || return 1
    ( cd -- "$work"
      GOMODCACHE="$modcache" GOCACHE="$work/gocache" GOENV=off GOWORK=off GOTOOLCHAIN=local \
        GOPROXY=off GOSUMDB=off timeout --kill-after=2s 30s go clean -modcache
    ) || return 1
    [[ ! -e $modcache && ! -L $modcache ]] || return 1
  fi
  rm -rf -- "$work" || return 1
  [[ ! -e $work ]]
}
on_exit() {
  local rc=$?
  trap - EXIT
  if (( ! disposed )); then
    printf 'WS504_ABORT stage=%s rc=%d\n' "$stage" "$rc" >&2
    if cleanup_case && cleanup_work; then
      printf 'WS504_ABORT_CLEANUP verified=yes\n' >&2
    else
      printf 'WS504_ABORT_CLEANUP verified=no\n' >&2
    fi
    (( rc != 0 )) || rc=1
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Host acquisition is separate from isolated execution. No test binary is
# executed here; only public pinned dependencies are acquired.
begin ACQUIRE
unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_AUTH_CONFIG
export DOCKER_HOST=unix:///var/run/docker.sock
export DOCKER_CONFIG="$work/docker" GOCACHE="$work/gocache" GOMODCACHE="$work/modules"
mkdir -p -- "$DOCKER_CONFIG" "$input"
[[ $(go version) == 'go version go1.26.5 linux/amd64' ]] || blocked wrong-toolchain
(
  cd -- "$source_root"
  export GOPROXY='https://proxy.golang.org' GOSUMDB='sum.golang.org'
  timeout --kill-after=5s 180s go mod download -json \
    github.com/Kome-Lab/Autostream-Contracts@v1.2.12-0.20260904044030-e96ac056e73e \
    github.com/Kome-Lab/Autostream-Contracts/v3lifecycle@v0.0.0-20261115145906-d32ea3514b1c \
    >"$work/module-pins.json"
  python3 -I -B "$verifier" modules "$work/module-pins.json"
  timeout --kill-after=5s 180s go mod download
  timeout --kill-after=5s 120s go mod verify
  git diff --exit-code -- go.mod go.sum
) >"$work/acquire.log" 2>&1 || blocked pinned-module-acquisition
printf 'WS504_MODULES verified=yes fixed_root_and_lifecycle=2\n'
timeout --kill-after=5s 120s docker pull --platform linux/amd64 "$image" >"$work/pull.log" 2>&1 || blocked pinned-image-acquisition
docker image inspect "$image" >"$work/image.json" 2>/dev/null || blocked pinned-image-readback
ok

begin COMPILE
export GOPROXY=off GOSUMDB=off
(
  cd -- "$source_root"
  timeout --kill-after=5s 180s go test -p 1 -buildvcs=false -tags ws504_mariadb_fixture -c \
    -o "$input/ws504.test" ./internal/remediation
  git diff --exit-code -- go.mod go.sum
) >"$work/compile.log" 2>&1 || blocked pinned-tagged-compilation
python3 -I -B "$verifier" source "$source_root/../ws504-controls" "$source_root"
python3 -I -B "$verifier" schema "$source_root" "$input/schema.sql"
chmod 0555 "$input/ws504.test"
chmod 0444 "$input/schema.sql"
cat >"$input/boot.sh" <<'BOOT'
#!/usr/bin/env bash
set -eu
case "$1" in local|concurrent|dropped) ;; *) exit 1 ;; esac
test "$(id -u nobody)" = 65534
test "$(id -g nobody)" = 65534
test "$(id -u mysql)" != 65534
install -d -m 0755 -o mysql -g mysql "/fixture/$1" /var/lib/mysql /run/mysqld
mariadb-install-db --user=mysql --datadir=/var/lib/mysql --skip-test-db \
  --auth-root-authentication-method=socket --auth-root-socket-user=root
exec gosu mysql mariadbd --datadir=/var/lib/mysql --skip-networking \
  --local-infile=0 --event-scheduler=DISABLED --default-storage-engine=InnoDB \
  --socket="/fixture/$1/mariadb.sock" --pid-file=/run/mysqld/server.pid
BOOT
chmod 0444 "$input/boot.sh"
chmod 0755 "$input"
[[ $(find "$input" -maxdepth 1 -type f | wc -l) == 3 ]] || blocked input-inventory
ok

# Only the compiled binary, exact schema and bootstrap are mounted read-only.
# Each parent has a fresh server/data tmpfs, no workspace/token/Docker socket.
for contrast in "${cases[@]}"; do
  begin DB_READY
  candidate="ws504-$GITHUB_RUN_ID-$contrast"
  prior=$(docker container ls -aq --filter "name=^/$candidate$") || blocked docker-list
  [[ -z $prior ]] || blocked container-name-collision
  name=$candidate case_name=$contrast
  current_id=$(docker container create --pull=never --platform linux/amd64 \
    --name "$name" --label "org.kome.ws504.run=$GITHUB_RUN_ID" --label "org.kome.ws504.case=$contrast" \
    --network none --read-only --no-healthcheck --security-opt no-new-privileges \
    --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
    --cap-add SETUID --cap-add SETGID --pids-limit 128 --memory 2g --cpus 1 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777,size=64m \
    --tmpfs /fixture:rw,noexec,nosuid,nodev,mode=0755,size=16m \
    --tmpfs /run/mysqld:rw,noexec,nosuid,nodev,mode=0755,size=16m \
    --tmpfs /var/lib/mysql:rw,noexec,nosuid,nodev,mode=0755,size=768m \
    --log-driver local --log-opt max-size=1m --log-opt max-file=1 --log-opt compress=false \
    --mount "type=bind,src=$input,dst=/input,readonly" \
    --entrypoint /bin/bash "$image" /input/boot.sh "$contrast") || blocked container-create
  [[ $current_id =~ ^[a-f0-9]{64}$ ]] || blocked container-identity
  docker container inspect --format '{{json .}}' "$current_id" |
    python3 -I -B "$verifier" container "$work/image.json" "$contrast" "$input" "$GITHUB_RUN_ID" created
  docker container start "$current_id" >/dev/null || blocked container-start
  docker container inspect --format '{{json .}}' "$current_id" |
    python3 -I -B "$verifier" container "$work/image.json" "$contrast" "$input" "$GITHUB_RUN_ID" running
  sock="/fixture/$contrast/mariadb.sock"
  ns="as_ws504_fixture_${contrast}_${GITHUB_RUN_ID}"
  [[ $ns =~ ^as_ws504_fixture_(local|concurrent|dropped)_[1-9][0-9]{0,19}$ && ${#ns} -le 64 ]] || blocked namespace
  sql() {
    timeout --kill-after=2s 5s docker exec -i "$current_id" \
      mariadb --no-defaults --protocol=SOCKET --socket="$sock" --user=root \
      --batch --skip-column-names --silent "$@"
  }
  test_sql() {
    timeout --kill-after=2s 5s docker exec --user 65534:65534 "$current_id" \
      mariadb --no-defaults --protocol=SOCKET --socket="$sock" --user=ws504_test \
      --database="$ns" --batch --skip-column-names --silent "$@"
  }
  ready=0
  for ((waited=0; waited<30; waited++)); do
    if [[ $(sql --execute='SELECT 1' 2>/dev/null) == 1 ]]; then ready=1; break; fi
    sleep 1
  done
  (( ready == 1 )) || blocked socket-readiness
  ok
  begin SERVER_SETTINGS
  server=$(sql --execute="SELECT CONCAT_WS('|',SUBSTRING_INDEX(VERSION(),'-',1),@@skip_networking,@@event_scheduler,@@local_infile,@@default_storage_engine)" 2>/dev/null)
  [[ $server == '11.8.9|ON|DISABLED|OFF|InnoDB' ]] || blocked server-settings
  ok
  begin CASE_SETUP
  {
    printf 'CREATE DATABASE %s;\nUSE %s;\nSET SESSION default_storage_engine=InnoDB;\n' "$ns" "$ns"
    cat -- "$input/schema.sql"
    printf "CREATE USER 'ws504_test'@'localhost' IDENTIFIED VIA unix_socket AS 'nobody';\n"
    printf "GRANT SELECT,INSERT,UPDATE,DELETE ON %s.remediation_actions TO 'ws504_test'@'localhost';\n" "$ns"
    printf "GRANT SELECT,INSERT,UPDATE,DELETE ON %s.ws504_fixture_state TO 'ws504_test'@'localhost';\n" "$ns"
    printf "GRANT SELECT,INSERT,DELETE ON %s.ws504_fixture_attempts TO 'ws504_test'@'localhost';\n" "$ns"
  } | sql >"$work/setup.log" 2>&1 || blocked fixture-provision
  inventory=$(sql --execute="
SELECT CONCAT_WS('|',
 (SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='$ns'),
 (SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='$ns' AND ENGINE='InnoDB'
 AND TABLE_NAME IN ('remediation_actions','ws504_fixture_state','ws504_fixture_attempts')),
 (SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$ns'),
 (SELECT COUNT(*) FROM mysql.event WHERE db='$ns'),
 (SELECT COUNT(*) FROM $ns.remediation_actions),
 (SELECT COUNT(*) FROM $ns.ws504_fixture_state),
 (SELECT COUNT(*) FROM $ns.ws504_fixture_attempts));" 2>/dev/null)
  [[ $inventory == '3|3|0|0|0|0|0' ]] || blocked fixture-inventory
  ok
  begin DB_IDENTITY
  identity=$(test_sql --execute="SELECT CONCAT_WS('|',CURRENT_USER(),@@external_user,DATABASE())" 2>/dev/null)
  [[ $identity == "ws504_test@localhost|nobody|$ns" ]] || blocked fixture-principal
  readback=$(test_sql --execute="SELECT CONCAT_WS('|',(SELECT COUNT(*) FROM remediation_actions),(SELECT COUNT(*) FROM ws504_fixture_state),(SELECT COUNT(*) FROM ws504_fixture_attempts))" 2>/dev/null)
  [[ $readback == '0|0|0' ]] || blocked fixture-authenticated-readback
  grants=$(sql --execute="
SELECT CONCAT_WS('|',TABLE_SCHEMA,TABLE_NAME,PRIVILEGE_TYPE,IS_GRANTABLE)
FROM information_schema.TABLE_PRIVILEGES WHERE GRANTEE='''ws504_test''@''localhost'''
ORDER BY TABLE_SCHEMA,TABLE_NAME,PRIVILEGE_TYPE" 2>/dev/null)
  expected_grants=$(for spec in remediation_actions:DELETE remediation_actions:INSERT remediation_actions:SELECT remediation_actions:UPDATE ws504_fixture_attempts:DELETE ws504_fixture_attempts:INSERT ws504_fixture_attempts:SELECT ws504_fixture_state:DELETE ws504_fixture_state:INSERT ws504_fixture_state:SELECT ws504_fixture_state:UPDATE; do
    printf '%s|%s|%s|NO\n' "$ns" "${spec%:*}" "${spec#*:}"
  done)
  [[ $grants == "$expected_grants" ]] || blocked table-grant-readback
  broader=$(sql --execute="SELECT CONCAT_WS('|',
 (SELECT COUNT(*) FROM information_schema.USER_PRIVILEGES WHERE GRANTEE='''ws504_test''@''localhost''' AND PRIVILEGE_TYPE!='USAGE'),
 (SELECT COUNT(*) FROM information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE='''ws504_test''@''localhost'''),
 (SELECT COUNT(*) FROM mysql.roles_mapping WHERE User='ws504_test' AND Host='localhost'))" 2>/dev/null)
  [[ $broader == '0|0|0' ]] || blocked broader-grant-readback
  printf 'WS504_DB_QUALIFIED case=%s tables=3 innodb=3 restricted_grants=11 authenticated=yes empty=yes\n' "$contrast"
  ok

  begin CASE_RUN
  filter=$(python3 -I -B "$verifier" filter "$contrast")
  dsn="ws504_test@unix($sock)/$ns?parseTime=true&loc=UTC"
  [[ -n $dsn && -n $ns ]] || blocked absent-fixture-inputs
  (
    ulimit -f 256
    timeout --kill-after=3s 70s docker exec --user 65534:65534 --workdir /input "$current_id" \
      /usr/bin/env -i HOME=/tmp PATH=/usr/bin:/bin GOMAXPROCS=2 TZ=UTC \
      AS_WS504_FIXTURE_DSN="$dsn" AS_WS504_FIXTURE_NAMESPACE="$ns" \
      /input/ws504.test -test.v=test2json "-test.run=$filter" -test.count=1 -test.timeout=45s
  ) >"$work/test.out" 2>&1 || blocked selected-test-or-timeout
  unset dsn
  ok
  begin CASE_VERIFY
  go tool test2json -p github.com/example/autostream-observability/internal/remediation \
    <"$work/test.out" >"$work/test.json" 2>"$work/parse.log" || blocked event-conversion
  python3 -I -B "$verifier" events "$contrast" "$work/test.out" "$work/test.json"
  remaining=$(test_sql --execute="SELECT CONCAT_WS('|',(SELECT COUNT(*) FROM remediation_actions),(SELECT COUNT(*) FROM ws504_fixture_state),(SELECT COUNT(*) FROM ws504_fixture_attempts))" 2>/dev/null)
  [[ $remaining == '0|0|0' ]] || blocked fixture-row-cleanup
  ok
  begin CLEANUP
  cleanup_case || blocked exact-container-cleanup
  ok
  (( completed += 1 ))
  printf 'WS504_CASE %s PASS_AND_DISPOSED\n' "$contrast"
done
(( completed == 3 )) || blocked parent-count
begin CLEANUP
cleanup_work || blocked exact-work-cleanup
disposed=1
ok
printf 'WS504_FINAL PASS parents=3 children=4 skip=0 failed=0 cleanup=verified synthetic_only=yes\n'
