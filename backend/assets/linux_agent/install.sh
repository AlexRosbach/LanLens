#!/usr/bin/env bash
# LanLens outbound Linux inventory-agent installer. Run as root.
set -euo pipefail

SERVER_URL=""
ENROLLMENT_TOKEN=""
INTERVAL_MINUTES=60
SCHEDULE_MODE="interval"
SCHEDULE_DAYS=""
SCHEDULE_TIME="09:00"
UPDATE_EXISTING=false
ASSET_DIRECTORY=""
EXPECTED_RELEASE_ID=""
TRUST_UNTRUSTED_CERTIFICATE=false
INSTALL_ARGS=("$@")
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server-url) SERVER_URL="${2:-}"; shift 2 ;;
    --enrollment-token) ENROLLMENT_TOKEN="${2:-}"; shift 2 ;;
    --interval-minutes) INTERVAL_MINUTES="${2:-}"; shift 2 ;;
    --schedule-mode) SCHEDULE_MODE="${2:-}"; shift 2 ;;
    --schedule-days) SCHEDULE_DAYS="${2:-}"; shift 2 ;;
    --schedule-time) SCHEDULE_TIME="${2:-}"; shift 2 ;;
    --update-existing) UPDATE_EXISTING=true; shift ;;
    --asset-directory) ASSET_DIRECTORY="${2:-}"; shift 2 ;;
    --expected-release-id) EXPECTED_RELEASE_ID="${2:-}"; shift 2 ;;
    --trust-untrusted-certificate) TRUST_UNTRUSTED_CERTIFICATE=true; shift ;;
    *) echo "Unknown installer option." >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Run this installer as root." >&2; exit 1; }
if [[ "$UPDATE_EXISTING" != true ]]; then
  [[ ${#ENROLLMENT_TOKEN} -ge 20 && ${#ENROLLMENT_TOKEN} -le 512 ]] || { echo "A valid --enrollment-token is required for enrollment." >&2; exit 1; }
fi
[[ "$INTERVAL_MINUTES" =~ ^[0-9]+$ && "$INTERVAL_MINUTES" -ge 5 && "$INTERVAL_MINUTES" -le 1440 ]] || { echo "--interval-minutes must be 5-1440." >&2; exit 1; }
[[ "$SCHEDULE_MODE" == "interval" || "$SCHEDULE_MODE" == "weekly" ]] || { echo "--schedule-mode must be interval or weekly." >&2; exit 1; }
if [[ "$SCHEDULE_MODE" == "weekly" ]]; then
  [[ "$SCHEDULE_DAYS" =~ ^[0-6](,[0-6])*$ ]] || { echo "--schedule-days must contain weekdays (0=Mon … 6=Sun)." >&2; exit 1; }
  [[ "$SCHEDULE_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || { echo "--schedule-time must use HH:MM." >&2; exit 1; }
fi
command -v python3 >/dev/null || { echo "python3 is required." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required." >&2; exit 1; }
command -v bash >/dev/null || { echo "bash is required." >&2; exit 1; }

INSTALL_DIR=/opt/lanlens-agent
CONFIG_DIR=/etc/lanlens-agent
LOG_DIR=/var/log/lanlens-agent
umask 077
install -d -m 0755 "$INSTALL_DIR"
install -d -m 0700 "$CONFIG_DIR"
install -d -m 0700 "$LOG_DIR"

# Bootstrap verification does not execute downloaded Python. The HTTPS origin,
# fixed file allowlist, release hash and both asset hashes are checked first.
if [[ -z "$ASSET_DIRECTORY" ]]; then
  ASSET_DIRECTORY=$(mktemp -d "$INSTALL_DIR/.download.XXXXXX")
  trap 'rm -rf -- "$ASSET_DIRECTORY"' EXIT
  python3 - "$SERVER_URL" "$ASSET_DIRECTORY" "$TRUST_UNTRUSTED_CERTIFICATE" <<'PY'
import hashlib, json, os, re, ssl, sys, urllib.parse, urllib.request, urllib.error
server, directory, trust_untrusted = sys.argv[1:]
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'Redirect refused', headers, fp)
try:
    parsed = urllib.parse.urlsplit(server)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None or parsed.password is not None or '?' in server or '#' in server
            or any(ord(char) <= 32 or ord(char) == 127 for char in server)):
        raise ValueError('Invalid HTTPS origin')
    _ = parsed.port
    decoded_path = urllib.parse.unquote(parsed.path)
    if ('\\' in decoded_path or re.search(r'%(?![0-9A-Fa-f]{2})', parsed.path)
            or any(ord(char) < 32 or ord(char) == 127 for char in decoded_path)
            or any(segment in ('.', '..') for segment in decoded_path.split('/'))):
        raise ValueError('Invalid server base path')
    server = server.rstrip('/')
    if trust_untrusted not in ('true', 'false'):
        raise ValueError('Invalid certificate trust setting')
    # This explicit installation option applies only to this origin. HTTPS, a
    # presented certificate, the checksum verification and redirect refusal
    # remain required even when its CA chain is not trusted locally.
    context = ssl._create_unverified_context() if trust_untrusted == 'true' else ssl.create_default_context()
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
    with opener.open(server + '/api/agents/linux/manifest', timeout=30) as response:
        raw = response.read(16385)
    if len(raw) > 16384:
        raise ValueError('Manifest too large')
    manifest = json.loads(raw)
    if (type(manifest.get('protocol')) is not int or manifest['protocol'] != 1 or manifest.get('platform') != 'linux'
            or not isinstance(manifest.get('files'), list) or len(manifest['files']) != 2
            or any(not isinstance(manifest.get(key), str) or not re.fullmatch(r'[A-Za-z0-9._+-]{1,64}', manifest[key]) for key in ('version', 'build'))):
        raise ValueError('Invalid Linux manifest')
    names = set()
    for item in manifest['files']:
        if (not isinstance(item, dict) or set(item) != {'name', 'path', 'sha256', 'size'}
                or item['name'] not in ('install.sh', 'lanlens-agent.py') or item['name'] in names
                or item['path'] != '/api/agents/linux/' + item['name']
                or not isinstance(item['sha256'], str) or not re.fullmatch(r'[a-f0-9]{64}', item['sha256'])
                or type(item['size']) is not int or not 1 <= item['size'] <= 8 * 1024 * 1024):
            raise ValueError('Invalid release asset')
        names.add(item['name'])
    identity = json.dumps({'version': manifest['version'], 'files': manifest['files']}, sort_keys=True, separators=(',', ':'))
    if hashlib.sha256(identity.encode()).hexdigest() != manifest.get('release_id'):
        raise ValueError('Release hash mismatch')
    for item in manifest['files']:
        with opener.open(server + item['path'], timeout=30) as response:
            content = response.read(item['size'] + 1)
        if len(content) != item['size'] or hashlib.sha256(content).hexdigest() != item['sha256']:
            raise ValueError('Asset size or checksum mismatch')
        with open(os.path.join(directory, item['name']), 'xb') as target:
            target.write(content)
            target.flush()
            os.fsync(target.fileno())
    with open(os.path.join(directory, 'manifest.json'), 'x') as target:
        json.dump(manifest, target)
        target.flush()
        os.fsync(target.fileno())
except Exception as error:
    raise SystemExit('Could not verify the Linux release (%s). Check the HTTPS endpoint, trusted CA and server version.' % type(error).__name__)
PY
  bash "$ASSET_DIRECTORY/install.sh" "${INSTALL_ARGS[@]}" --asset-directory "$ASSET_DIRECTORY"
  exit $?
fi

# Supplied stages are root-only and are rechecked before importing their code.
python3 - "$ASSET_DIRECTORY" "$EXPECTED_RELEASE_ID" <<'PY'
import hashlib, json, os, re, stat, sys
directory, expected = sys.argv[1:]
try:
    info = os.lstat(directory)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError('Unsafe staging directory')
    descriptor = os.open(os.path.join(directory, 'manifest.json'), os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor) as source:
        if os.fstat(source.fileno()).st_size > 16384:
            raise ValueError('Oversized manifest')
        manifest = json.load(source)
    if (type(manifest.get('protocol')) is not int or manifest['protocol'] != 1 or manifest.get('platform') != 'linux'
            or not isinstance(manifest.get('files'), list) or len(manifest['files']) != 2):
        raise ValueError('Invalid manifest')
    identity = json.dumps({'version': manifest['version'], 'files': manifest['files']}, sort_keys=True, separators=(',', ':'))
    release = hashlib.sha256(identity.encode()).hexdigest()
    if release != manifest.get('release_id') or expected and release != expected:
        raise ValueError('Unexpected release')
    names = set()
    for item in manifest['files']:
        if (item.get('name') not in ('install.sh', 'lanlens-agent.py') or item['name'] in names
                or item.get('path') != '/api/agents/linux/' + item['name'] or type(item.get('size')) is not int
                or not 1 <= item['size'] <= 8 * 1024 * 1024 or not re.fullmatch(r'[a-f0-9]{64}', str(item.get('sha256', '')))):
            raise ValueError('Invalid asset')
        names.add(item['name'])
        descriptor = os.open(os.path.join(directory, item['name']), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, 'rb') as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1
                    or info.st_size != item['size'] or hashlib.sha256(source.read(item['size'] + 1)).hexdigest() != item['sha256']):
                raise ValueError('Asset verification failed')
except Exception as error:
    raise SystemExit('Refusing an unsafe or unverified update stage (%s).' % type(error).__name__)
PY

BACKUP_DIRECTORY=$(mktemp -d "$INSTALL_DIR/.previous.XXXXXX")
AGENT_WAS_RUNNING=false
FILES_CHANGED=false
finish_install() {
  install_result=$?
  recovery_needed=false
  if [[ "$install_result" -ne 0 ]]; then
    if [[ "$FILES_CHANGED" == true ]]; then
      systemctl stop lanlens-agent.service || recovery_needed=true
      python3 - "$ASSET_DIRECTORY/lanlens-agent.py" "$BACKUP_DIRECTORY" <<'PY' || recovery_needed=true
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('lanlens_restore', sys.argv[1])
agent = importlib.util.module_from_spec(spec); spec.loader.exec_module(agent)
with open(os.path.join(sys.argv[2], 'backups.json')) as source:
    agent.restore_bundle(json.load(source))
PY
      systemctl daemon-reload || recovery_needed=true
    fi
    if [[ "$AGENT_WAS_RUNNING" == true ]]; then systemctl start lanlens-agent.service || recovery_needed=true; fi
  fi
  if [[ "$recovery_needed" == true ]]; then
    echo "Recovery was incomplete. Keep and inspect the previous bundle at: $BACKUP_DIRECTORY" >&2
  else
    rm -rf -- "$BACKUP_DIRECTORY"
  fi
}
trap finish_install EXIT

python3 - "$ASSET_DIRECTORY/lanlens-agent.py" "$ASSET_DIRECTORY" "$EXPECTED_RELEASE_ID" "$BACKUP_DIRECTORY" <<'PY'
import importlib.util, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('lanlens_installer', sys.argv[1])
agent = importlib.util.module_from_spec(spec); spec.loader.exec_module(agent)
agent.verify_release_directory(sys.argv[2], sys.argv[3] or None)
agent.atomic_json(os.path.join(sys.argv[4], 'backups.json'), agent.backup_bundle(sys.argv[4]))
PY
if systemctl is-active --quiet lanlens-agent.service; then
  AGENT_WAS_RUNNING=true
  systemctl stop lanlens-agent.service
fi

python3 - "$ASSET_DIRECTORY/lanlens-agent.py" "$SERVER_URL" "$ENROLLMENT_TOKEN" "$INTERVAL_MINUTES" "$SCHEDULE_MODE" "$SCHEDULE_DAYS" "$SCHEDULE_TIME" "$UPDATE_EXISTING" "$TRUST_UNTRUSTED_CERTIFICATE" <<'PY'
import importlib.util, sys
sys.dont_write_bytecode = True
source_path, server, token, interval, mode, days, clock, updating, trust_untrusted = sys.argv[1:]
spec = importlib.util.spec_from_file_location('lanlens_installer', source_path)
agent = importlib.util.module_from_spec(spec); spec.loader.exec_module(agent)
try:
    schedule = {'interval_minutes': int(interval), 'schedule_mode': mode,
                'schedule_days': [int(day) for day in days.split(',') if day], 'schedule_time': clock if mode == 'weekly' else None}
    result = agent.prepare_installation(server, token, schedule, updating == 'true', trust_untrusted == 'true')
    print('Existing identity and schedule retained.' if result == 'existing' else 'Linux enrollment confirmed.')
except Exception as error:
    raise SystemExit('Enrollment preparation failed: ' + agent.safe_error(error))
PY

FILES_CHANGED=true
AGENT_PENDING=$(mktemp "$INSTALL_DIR/.agent.XXXXXX.py")
install -m 0755 "$ASSET_DIRECTORY/lanlens-agent.py" "$AGENT_PENDING"
mv -f "$AGENT_PENDING" "$INSTALL_DIR/lanlens-agent.py"
cat >/etc/systemd/system/lanlens-agent.service <<'UNIT'
[Unit]
Description=LanLens Outbound Linux Inventory Agent
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/lanlens-agent/lanlens-agent.py --daemon
Restart=always
RestartSec=15
TimeoutStopSec=360
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
RuntimeDirectory=lanlens-agent
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
ReadWritePaths=/etc/lanlens-agent /var/log/lanlens-agent /run/lanlens-agent
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/lanlens-agent-update.service <<'UNIT'
[Unit]
Description=LanLens verified inventory-agent update
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/lanlens-agent/lanlens-agent.py --apply-update
TimeoutStartSec=900
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/lanlens-agent /etc/lanlens-agent /var/log/lanlens-agent /etc/systemd/system /usr/local/bin /run/lanlens-agent
UMask=0077
UNIT
chmod 0644 /etc/systemd/system/lanlens-agent.service /etc/systemd/system/lanlens-agent-update.service
cat >/usr/local/bin/lanlens-agent <<'CLI'
#!/usr/bin/env bash
set -euo pipefail
exec /usr/bin/python3 /opt/lanlens-agent/lanlens-agent.py --cli "$@"
CLI
chmod 0755 /usr/local/bin/lanlens-agent
systemctl daemon-reload
systemctl enable lanlens-agent.service
systemctl restart lanlens-agent.service

# Publish release metadata only after the actual daemon has started with the
# verified source. This separate file cannot roll back inventory sequence state.
python3 - "$ASSET_DIRECTORY/lanlens-agent.py" "$ASSET_DIRECTORY" "$EXPECTED_RELEASE_ID" <<'PY'
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('lanlens_installer', sys.argv[1])
agent = importlib.util.module_from_spec(spec); spec.loader.exec_module(agent)
manifest = agent.verify_release_directory(sys.argv[2], sys.argv[3] or None)
script_hash = next(item['sha256'] for item in manifest['files'] if item['name'] == 'lanlens-agent.py')
if not agent.wait_for_running(script_hash):
    raise SystemExit('The installed daemon did not become ready; restoring the previous bundle.')
agent.atomic_json(agent.RELEASE_FILE, {**{key: manifest[key] for key in ('version', 'build', 'release_id')}, 'script_sha256': script_hash}, preserve_previous=True)
agent.control_request('status')
PY
echo "LanLens Linux Agent is ready. Use 'lanlens-agent status', 'sudo lanlens-agent settings', or 'sudo lanlens-agent sync --wait'."
