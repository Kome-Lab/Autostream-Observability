#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C

blocked() { printf 'WS502_BLOCKED %s\n' "$1" >&2; exit 1; }

stage=ACQUIRE
operation=PREPARE
stage_begin() {
  case "$1" in
    ACQUIRE|COMPILE|DB_READY|SERVER_SETTINGS|DB_INVENTORY|DB_IDENTITY|CASE_SETUP|CASE_RUN|CASE_VERIFY|CLEANUP)
      stage=$1 ;;
    *) stage=UNKNOWN ;;
  esac
  stage_operation "$2"
  printf 'WS502_STAGE stage=%s status=BEGIN\n' "$stage" >&2 || :
}
stage_operation() {
  case "$1" in
    PREPARE|READ|COMPARE|EXECUTE|VERIFY|DISPOSE) operation=$1 ;;
    *) operation=UNKNOWN ;;
  esac
}
stage_ok() {
  printf 'WS502_STAGE stage=%s status=OK\n' "$stage" >&2 || :
}
stage_failure() {
  printf 'WS502_FAIL stage=%s operation=%s rc=%d\n' "$stage" "$operation" "$1" >&2 || :
}

readonly image='docker.io/library/mariadb@sha256:d36f18d65a0459510b8b0f643b226a6d299e3206486e2b64ff20754a6d291707'
readonly parent='TestWS502ChannelTestMariaDBFixture'
readonly -a cases=(accept revoked concurrent ack-lost result-not-written reopen)
stage_begin ACQUIRE PREPARE
[[ -n ${1:-} && -n ${RUNNER_TEMP:-} && ${GITHUB_RUN_ID:-} =~ ^[1-9][0-9]{0,19}$ ]] || blocked arguments
source_root=$(realpath -e -- "$1")
controls=$(dirname "$(realpath -e -- "$0")")
verifier="$controls/verify-ws5-02-isolated-fixtures.py"
work=$(mktemp -d -- "$RUNNER_TEMP/ws502-job.XXXXXXXX")
input="$work/input"
name=''
case_name=''
current_id=''
removed=0
status=0
readonly work input

cleanup_case() {
  [[ -n $name ]] || return 0
  local seen labels
  seen=$(docker container ls -aq --no-trunc --filter "name=^/${name}$") || return 1
  if [[ -n $seen ]]; then
    [[ $seen =~ ^[a-f0-9]{64}$ && ( -z $current_id || $seen == "$current_id" ) ]] || return 1
    labels=$(docker container inspect --format '{{index .Config.Labels "org.kome.ws502.run"}}/{{index .Config.Labels "org.kome.ws502.case"}}' "$seen") || return 1
    [[ $labels == "$GITHUB_RUN_ID/$case_name" ]] || return 1
    docker container rm --force --volumes "$seen" >/dev/null || return 1
  fi
  seen=$(docker container ls -aq --no-trunc --filter "name=^/${name}$") || return 1
  [[ -z $seen ]] || return 1
  name=''
  case_name=''
  current_id=''
}

cleanup_work() {
  [[ $work == "$RUNNER_TEMP"/ws502-job.* && -d $work && ! -L $work ]] || return 1
  local modcache="$work/modules"
  [[ -O $work && $(realpath -e -- "$work") == "$work" && ! -L $modcache ]] || return 1
  if [[ -e $modcache ]]; then
    [[ -d $modcache && -O $modcache && $(realpath -e -- "$modcache") == "$modcache" ]] || return 1
    ( cd -- "$work" &&
      GOMODCACHE="$modcache" GOCACHE="$work/gocache" GOENV=off GOWORK=off GOTOOLCHAIN=local \
        GOPROXY=off GOSUMDB=off timeout --kill-after=2s 30s go clean -modcache ) || return 1
    [[ ! -e $modcache && ! -L $modcache ]] || return 1
  fi
  rm -rf -- "$work" || return 1
  [[ ! -e $work ]]
}

on_exit() {
  local code=$?
  trap - EXIT
  if (( code != 0 )); then stage_failure "$code"; fi
  if (( ! removed )); then
    stage_begin CLEANUP DISPOSE
    if cleanup_case && cleanup_work; then
      stage_ok
      if (( code == 0 )); then
        stage_failure 1
        code=1
      fi
    else
      stage_failure 1
      printf 'WS502_BLOCKED cleanup could not be verified\n' >&2
      code=1
    fi
  fi
  exit "$code"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Preparation may reach only approved dependency registries; no fixture runs
# during acquisition. Use a private, empty Docker config to avoid proxy or
# credential inheritance. An acquisition failure does not permit tag fallback.
[[ ${RUNNER_ENVIRONMENT:-} == github-hosted && -S /var/run/docker.sock && ! -L /var/run/docker.sock ]] || blocked hosted-local-docker
unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_AUTH_CONFIG
export DOCKER_HOST=unix:///var/run/docker.sock
export DOCKER_CONFIG="$work/docker" GOCACHE="$work/gocache" GOMODCACHE="$work/modules"
mkdir -p -- "$DOCKER_CONFIG" "$input/internal/httpapi" "$input/internal/notifications/testdata"
[[ $(go version) == 'go version go1.26.5 linux/amd64' ]] || blocked wrong-toolchain
stage_ok
stage_begin COMPILE EXECUTE
(
  cd -- "$source_root"
  export GOPROXY='https://proxy.golang.org' GOSUMDB='sum.golang.org'
  go mod download
  go mod verify
  git diff --exit-code -- go.mod go.sum
  export GOPROXY=off GOSUMDB=off
  go build -p 1 -buildvcs=false ./internal/httpapi ./internal/notifications
  go test -p 1 -buildvcs=false -c -o "$input/ws502.test" ./internal/httpapi
  git diff --exit-code -- go.mod go.sum
) >"$work/compile.log" 2>&1 || blocked pinned-acquisition-or-compile
stage_ok
stage_begin ACQUIRE EXECUTE
timeout --kill-after=5s 120s docker pull --platform linux/amd64 "$image" >"$work/pull.log" 2>&1 || blocked image-acquisition
export GOPROXY=off
image_id=$(docker image inspect --format '{{.Id}}' "$image")
[[ $image_id =~ ^sha256:[a-f0-9]{64}$ ]] || blocked image-identity

chmod 0555 "$input/ws502.test"
install -m 0444 -- "$source_root/internal/httpapi/testdata/ws5-02-mariadb-fixture.sql" "$input/schema.sql"
for fixture in effect-profile.json effect-request.json; do
  install -m 0444 -- "$source_root/internal/notifications/testdata/$fixture" "$input/internal/notifications/testdata/$fixture"
done
cat >"$input/boot.sh" <<'BOOT'
#!/usr/bin/env bash
set -eu
case "$1" in accept|revoked|concurrent|ack-lost|result-not-written|reopen) ;; *) exit 1 ;; esac
test "$(id -u nobody)" = 65534
test "$(id -g nobody)" = 65534
test "$(id -u mysql)" != 65534
install -d -m 0755 -o mysql -g mysql "/fixture/$1" /var/lib/mysql /run/mysqld
mariadb-install-db --user=mysql --datadir=/var/lib/mysql --skip-test-db \
  --auth-root-authentication-method=socket --auth-root-socket-user=root
exec gosu mysql mariadbd --datadir=/var/lib/mysql --skip-networking \
  --local-infile=0 --event-scheduler=DISABLED \
  --socket="/fixture/$1/mariadb.sock" --pid-file=/run/mysqld/server.pid
BOOT
chmod 0444 "$input/boot.sh"
chmod 0755 "$input" "$input/internal" "$input/internal/"{httpapi,notifications,notifications/testdata}

# Only the compiled test and three frozen non-secret fixtures plus bootstrap are
# available inside the container. The host workspace, Docker socket, CI token
# and runner credentials are not passed.
stage_ok
for contrast in "${cases[@]}"; do
  stage_begin DB_READY PREPARE
  candidate="ws502-$GITHUB_RUN_ID-$contrast"
  prior=$(docker container ls -aq --filter "name=^/${candidate}$") || blocked docker-list
  [[ -z $prior ]] || blocked container-name-collision
  name=$candidate
  case_name=$contrast
  current_id=$(docker container create --pull=never --platform linux/amd64 \
    --name "$name" --label "org.kome.ws502.run=$GITHUB_RUN_ID" --label "org.kome.ws502.case=$contrast" \
    --network none --read-only --no-healthcheck --security-opt no-new-privileges \
    --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
    --cap-add SETUID --cap-add SETGID --pids-limit 128 --memory 2g --cpus 1 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777,size=64m \
    --tmpfs /fixture:rw,noexec,nosuid,nodev,mode=0755,size=16m \
    --tmpfs /run/mysqld:rw,noexec,nosuid,nodev,mode=0755,size=16m \
    --tmpfs /var/lib/mysql:rw,noexec,nosuid,nodev,mode=0755,size=768m \
    --mount "type=bind,src=$input,dst=/input,readonly" \
    --entrypoint /bin/bash "$image" /input/boot.sh "$contrast") || blocked container-create
  [[ $current_id =~ ^[a-f0-9]{64}$ ]] || blocked container-identity
  docker container inspect --format '{{json .}}' "$current_id" |
    python3 -I -B "$verifier" container "$image_id" "$contrast" "$input" "$GITHUB_RUN_ID" created
  docker container start "$current_id" >/dev/null || blocked container-start
  docker container inspect --format '{{json .}}' "$current_id" |
    python3 -I -B "$verifier" container "$image_id" "$contrast" "$input" "$GITHUB_RUN_ID" running

  sock="/fixture/$contrast/mariadb.sock"
  sql() {
    timeout --kill-after=2s 4s docker exec -i "$current_id" \
      mariadb --no-defaults --protocol=SOCKET --socket="$sock" --user=root \
      --batch --skip-column-names --silent "$@"
  }
  ready=0
  for ((waited=0; waited<30; waited++)); do
    if [[ $(sql --execute='SELECT 1' 2>/dev/null) == 1 ]]; then ready=1; break; fi
    sleep 1
  done
  (( ready == 1 )) || blocked socket-readiness
  stage_ok
  stage_begin SERVER_SETTINGS READ
  server=$(sql --execute="SELECT CONCAT_WS('|',SUBSTRING_INDEX(VERSION(),'-',1),@@skip_networking,@@event_scheduler,@@local_infile)" 2>/dev/null)
  stage_operation COMPARE
  if [[ $server != '11.8.9|ON|DISABLED|OFF' ]]; then
    version_match=unknown network_match=unknown scheduler_match=unknown local_infile_match=unknown
    if [[ $server != *$'\n'* && $server =~ ^([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)$ ]]; then
      version_match=no network_match=no scheduler_match=no local_infile_match=no
      [[ ${BASH_REMATCH[1]} == '11.8.9' ]] && version_match=yes
      [[ ${BASH_REMATCH[2]} == 'ON' ]] && network_match=yes
      [[ ${BASH_REMATCH[3]} == 'DISABLED' ]] && scheduler_match=yes
      [[ ${BASH_REMATCH[4]} == 'OFF' ]] && local_infile_match=yes
    fi
    printf 'WS502_SETTINGS_MATCH version=%s skip_networking=%s event_scheduler=%s local_infile=%s\n' \
      "$version_match" "$network_match" "$scheduler_match" "$local_infile_match" >&2
    blocked server-settings
  fi

  stage_ok
  stage_begin CASE_SETUP PREPARE
  # Separately owned DB and nonce for every contrast. Use MariaDB 11.8 Unix
  # peer identity mapping to not give the test a password or root identity.
  nonce=$(python3 -I -B -c 'import secrets; print(secrets.token_hex(16))')
  [[ $nonce =~ ^[0-9a-f]{32}$ ]] || blocked nonce
  {
    printf '%s\n' 'CREATE DATABASE autostream_ws5_02_fixture;' 'USE autostream_ws5_02_fixture;'
    cat -- "$input/schema.sql"
    printf "INSERT INTO ws5_02_fixture_marker(singleton,nonce) VALUES (1,'%s');\n" "$nonce"
    cat <<'SQL'
CREATE USER 'ws5_02_test'@'localhost' IDENTIFIED VIA unix_socket AS 'nobody';
GRANT SELECT ON autostream_ws5_02_fixture.ws5_02_fixture_marker TO 'ws5_02_test'@'localhost';
GRANT SELECT, INSERT (effect_id), UPDATE (snapshot) ON autostream_ws5_02_fixture.ws5_02_effect_journal TO 'ws5_02_test'@'localhost';
SQL
  } | sql >"$work/setup.log" 2>&1 || blocked fixture-provision
  printf '%s' "$nonce" | timeout --kill-after=2s 5s docker exec -i "$current_id" /bin/bash -c \
    'set -e; umask 077; cat > "$1/nonce"; chmod 0444 "$1/nonce"; test -S "$1/mariadb.sock"' _ "/fixture/$contrast" \
    >"$work/nonce.log" 2>&1 || blocked fixture-marker
  stage_ok
  stage_begin DB_INVENTORY READ
  inventory=$(sql --execute="
SELECT CONCAT_WS('|',
 (SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='autostream_ws5_02_fixture'),
 (SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='autostream_ws5_02_fixture' AND ENGINE='InnoDB' AND TABLE_NAME IN ('ws5_02_fixture_marker','ws5_02_effect_journal')),
 (SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='autostream_ws5_02_fixture'),
 (SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA='autostream_ws5_02_fixture'),
 (SELECT COUNT(*) FROM autostream_ws5_02_fixture.ws5_02_fixture_marker WHERE singleton=1),
 (SELECT COUNT(*) FROM autostream_ws5_02_fixture.ws5_02_effect_journal));" 2>/dev/null)
  stage_operation COMPARE
  [[ $inventory == '2|2|0|0|1|0' ]] || blocked fixture-inventory
  stage_ok
  stage_begin DB_IDENTITY READ
  identity=$(timeout --kill-after=2s 5s docker exec --user 65534:65534 "$current_id" \
    mariadb --no-defaults --protocol=SOCKET --socket="$sock" --user=ws5_02_test \
    --batch --skip-column-names --silent --execute="SELECT CONCAT_WS('|',CURRENT_USER(),@@external_user)" 2>/dev/null)
  stage_operation COMPARE
  [[ $identity == 'ws5_02_test@localhost|nobody' ]] || blocked fixture-principal

  stage_ok
  stage_begin CASE_RUN EXECUTE
  # Run only the exact child of the exact parent; no fallback and no other suite.
  # Raw output stays in job-local bounded temporary storage.
  (
    ulimit -f 256
    timeout --kill-after=3s 60s docker exec --user 65534:65534 --workdir /input/internal/httpapi "$current_id" \
      /usr/bin/env -i HOME=/tmp PATH=/usr/bin:/bin GOMAXPROCS=2 AUTOSTREAM_WS5_02_FIXTURE_ROOT=/fixture \
      /input/ws502.test -test.v=test2json "-test.run=^$parent$/^$contrast$" -test.count=1 -test.timeout=45s
  ) >"$work/test.out" 2>&1 || blocked contrast-failed-or-timeout
  stage_ok
  stage_begin CASE_VERIFY VERIFY
  go tool test2json -p ws502 <"$work/test.out" >"$work/test.json" 2>"$work/parse.log" ||
    blocked test-events-unreadable
  python3 -I -B "$verifier" events "$contrast" "$work/test.json"
  stage_ok
  stage_begin CLEANUP DISPOSE
  # Runtime inspection admitted no Docker volume or unreviewed mount.
  cleanup_case || blocked exact-container-cleanup
  stage_ok
  (( status += 1 ))
  printf 'WS502_CONTRAST %s PASS_AND_DISPOSED\n' "$contrast"
done
(( status == 6 )) || blocked contrast-count
# The run's transient Docker containers/tmpfs, binary and local raw logs must
# be gone before final PASS. A killed job with no end receipt is not a PASS.
stage_begin CLEANUP DISPOSE
cleanup_work || blocked exact-temp-cleanup
removed=1
stage_ok
printf 'WS502_FINAL PASS contrasts=6 skipped=0 cleanup=verified synthetic_only=yes\n'
