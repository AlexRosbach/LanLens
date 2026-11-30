#!/usr/bin/env bash
# LanLens outbound Linux inventory-agent installer. Run as root.
set -euo pipefail

SERVER_URL=""
unset ENROLLMENT_TOKEN
INTERVAL_MINUTES=60
SCHEDULE_MODE="interval"
SCHEDULE_DAYS=""
SCHEDULE_TIME="09:00"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server-url) SERVER_URL="${2:-}"; shift 2 ;;
    --enrollment-token) ENROLLMENT_TOKEN="${2:-}"; shift 2 ;;
    --interval-minutes) INTERVAL_MINUTES="${2:-}"; shift 2 ;;
    --schedule-mode) SCHEDULE_MODE="${2:-}"; shift 2 ;;
    --schedule-days) SCHEDULE_DAYS="${2:-}"; shift 2 ;;
    --schedule-time) SCHEDULE_TIME="${2:-}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Run this installer as root." >&2; exit 1; }
[[ "$SERVER_URL" =~ ^https:// ]] || { echo "--server-url must use HTTPS." >&2; exit 1; }
[[ -n "${ENROLLMENT_TOKEN:-}" && ${#ENROLLMENT_TOKEN} -ge 20 ]] || { echo "A valid --enrollment-token is required." >&2; exit 1; }
[[ "$INTERVAL_MINUTES" =~ ^[0-9]+$ && "$INTERVAL_MINUTES" -ge 5 && "$INTERVAL_MINUTES" -le 1440 ]] || { echo "--interval-minutes must be 5-1440." >&2; exit 1; }
[[ "$SCHEDULE_MODE" == "interval" || "$SCHEDULE_MODE" == "weekly" ]] || { echo "--schedule-mode must be interval or weekly." >&2; exit 1; }
if [[ "$SCHEDULE_MODE" == "weekly" ]]; then
  [[ "$SCHEDULE_DAYS" =~ ^[0-6](,[0-6])*$ ]] || { echo "--schedule-days must contain one or more weekdays (0=Mon … 6=Sun)." >&2; exit 1; }
  [[ "$SCHEDULE_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || { echo "--schedule-time must use HH:MM." >&2; exit 1; }
fi
command -v curl >/dev/null || { echo "curl is required." >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required." >&2; exit 1; }

SERVER_URL="${SERVER_URL%/}"
INSTALL_DIR=/opt/lanlens-agent
CONFIG_DIR=/etc/lanlens-agent
LOG_DIR=/var/log/lanlens-agent
umask 077
install -d -m 0755 "$INSTALL_DIR"
install -d -m 0700 "$CONFIG_DIR"
install -d -m 0700 "$LOG_DIR"
AGENT_PENDING=$(mktemp "$INSTALL_DIR/.agent.XXXXXX.py")
AGENT_WAS_RUNNING=false
finish_install() {
  install_result=$?
  rm -f "$AGENT_PENDING"
  if [[ "$install_result" -ne 0 && "$AGENT_WAS_RUNNING" == true ]]; then
    systemctl start lanlens-agent.service || true
  fi
}
trap finish_install EXIT
curl --fail --silent --show-error --proto '=https' "$SERVER_URL/api/agents/linux/lanlens-agent.py" -o "$AGENT_PENDING"
python3 - "$AGENT_PENDING" <<'PY'
import ast, sys
with open(sys.argv[1], encoding="utf-8") as source:
    ast.parse(source.read())
PY
if systemctl is-active --quiet lanlens-agent.service; then
  AGENT_WAS_RUNNING=true
  systemctl stop lanlens-agent.service
fi

python3 - "$SERVER_URL" "$ENROLLMENT_TOKEN" "$INTERVAL_MINUTES" "$SCHEDULE_MODE" "$SCHEDULE_DAYS" "$SCHEDULE_TIME" "$AGENT_PENDING" <<'PY'
import importlib.util, json, os, socket, sys, urllib.error
sys.dont_write_bytecode = True
server, token, interval, schedule_mode, schedule_days, schedule_time, source_path = sys.argv[1:]
spec = importlib.util.spec_from_file_location("lanlens_installer_agent", source_path)
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)
config = None
try:
    if os.path.exists(agent.CONFIG):
        with open(agent.CONFIG, encoding="utf-8") as saved:
            config = json.load(saved)
        if config.get("server_url", "").rstrip("/") != server or not config.get("agent_id") or not config.get("agent_secret"):
            raise ValueError("Saved enrollment does not match this server; restore the original configuration")
        try:
            identity = agent.request_json(server + "/api/agents/identity", credential=config["agent_id"] + "." + config["agent_secret"])
        except urllib.error.HTTPError as error:
            if error.code != 401:
                raise
            error.close()
            # A revoked legacy identity without its MAC cannot be guessed from
            # the current interface order. Keep the saved configuration intact.
            if not agent.normalise_mac(config.get("primary_mac")):
                raise ValueError("Restore the enrolled primary_mac before recovering this legacy registration")
        else:
            mac = agent.normalise_mac(identity.get("primary_mac"))
            if (identity.get("status") != "active" or identity.get("agent_id") != config["agent_id"]
                    or identity.get("platform") != "linux" or not mac
                    or config.get("primary_mac") and agent.normalise_mac(config["primary_mac"]) != mac):
                raise ValueError("Saved enrollment does not match the confirmed Linux identity")
            config["primary_mac"] = mac
            config["sequence"] = max(int(config.get("sequence", 0)), int(identity.get("last_sequence", 0)))
            agent.save_config(config)
            print("Existing enrollment confirmed; updating without consuming another token.")
            raise SystemExit(0)
    mac, ips = agent.primary_network(config.get("primary_mac") if config else None)
    if not mac:
        raise ValueError("No valid network identity found")
    days = sorted({int(day) for day in schedule_days.split(",") if day != ""})
    if config:
        interval = int(config.get("interval_minutes", 60))
        if not 5 <= interval <= 1440:
            raise ValueError("Invalid saved reporting interval")
        schedule_mode, days, schedule_time = agent.normalise_schedule(config)
    payload = {"token": token, "hostname": socket.gethostname(), "primary_mac": mac,
               "os_info": agent.os_pretty_name(), "kernel_version": agent.run(["uname", "-r"]),
               "ip_addresses": ips, "platform": "linux", "report_interval_minutes": int(interval),
               "schedule_mode": schedule_mode, "schedule_days": days,
               "schedule_time": schedule_time if schedule_mode == "weekly" else None}
    enrolled = agent.request_json(server + "/api/agents/enroll", payload=payload)
    if not enrolled.get("agent_id") or not enrolled.get("agent_secret"):
        raise ValueError("Server did not return valid enrollment credentials")
    config = config or {"server_url": server, "interval_minutes": int(interval), "schedule_mode": schedule_mode,
                       "schedule_days": days, "schedule_time": schedule_time, "platform": "linux"}
    config.update({"agent_id": enrolled["agent_id"], "agent_secret": enrolled["agent_secret"], "primary_mac": mac, "sequence": 0})
    agent.save_config(config)
except urllib.error.HTTPError as error:
    status = error.code
    error.close()
    raise SystemExit("LanLens request failed (HTTP %s). Check the HTTPS endpoint and use a fresh token for a revoked registration." % status)
except (OSError, ValueError, KeyError, TypeError) as error:
    # No raw response, credentials, command arguments or serialized configuration.
    raise SystemExit("Could not prepare enrollment (%s); check the saved configuration, connectivity, trusted CA and disk permissions." % type(error).__name__)
PY
chmod 0755 "$AGENT_PENDING"
mv -f "$AGENT_PENDING" "$INSTALL_DIR/lanlens-agent.py"

cat >/etc/systemd/system/lanlens-agent.service <<'UNIT'
[Unit]
Description=LanLens Outbound Linux Inventory Agent
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/lanlens-agent/lanlens-agent.py
Restart=always
RestartSec=15
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/etc/lanlens-agent /var/log/lanlens-agent
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable lanlens-agent.service
systemctl restart lanlens-agent.service
cat >/usr/local/bin/lanlens-agent <<'STATUS'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-status}" in
  status)
    systemctl --no-pager status lanlens-agent.service
    echo
    echo "Schedule configuration:"
    python3 - <<'PY'
import json
with open('/etc/lanlens-agent/agent.json', encoding='utf-8') as source:
    config = json.load(source)
fields = ('server_url', 'platform', 'interval_minutes', 'schedule_mode', 'schedule_days', 'schedule_time', 'sequence')
print(json.dumps({key: config.get(key) for key in fields}, indent=2))
PY
    ;;
  restart) systemctl restart lanlens-agent.service ;;
  logs) journalctl -u lanlens-agent.service -n "${2:-100}" --no-pager ;;
  *) echo "Usage: lanlens-agent {status|restart|logs [lines]}" >&2; exit 2 ;;
esac
STATUS
chmod 0755 /usr/local/bin/lanlens-agent
echo "LanLens Linux Agent was installed, enrolled and started. The initial inventory scan is running now; use 'lanlens-agent status' for local status."
