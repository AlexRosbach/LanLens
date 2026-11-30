"""Fixed, content-addressed agent bundles and centrally requested updates.

Only files shipped inside this LanLens installation are advertised. Neither a
user nor an agent can supply an executable URL, path, command or installer flag.
The endpoint's configured HTTPS trust policy authenticates this publisher.
"""
import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..models import WindowsAgent
from ..version import APP_VERSION, BUILD_CODE

ASSET_ROOT = Path(__file__).resolve().parents[1] / "assets"
AGENT_FILES = {
    "windows": ("install.ps1", "uninstall.ps1", "LanLensAgent.cs", "LanLensAgentTray.cs", "LanLensAgent.ico"),
    "linux": ("install.sh", "lanlens-agent.py"),
}
ACTIVE_UPDATE_STATES = {"queued", "downloading", "installing"}


@lru_cache(maxsize=2)
def get_agent_manifest(platform: str) -> dict[str, Any]:
    if platform not in AGENT_FILES:
        raise ValueError("Unsupported agent platform")
    files = []
    for name in AGENT_FILES[platform]:
        data = (ASSET_ROOT / (platform + "_agent") / name).read_bytes()
        files.append({"name": name, "path": f"/api/agents/{platform}/{name}",
                      "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
    # A new container build with identical agent assets does not require an
    # endpoint update. Changed assets or app version do produce a new release.
    identity = json.dumps({"version": APP_VERSION, "files": files}, sort_keys=True, separators=(",", ":"))
    return {"protocol": 1, "platform": platform, "version": APP_VERSION, "build": BUILD_CODE,
            "release_id": hashlib.sha256(identity.encode()).hexdigest(), "files": files}


def pending_agent_update(agent: WindowsAgent) -> dict[str, str] | None:
    if (not agent.update_capable or agent.revoked_at is not None or not agent.update_request_id
            or agent.update_status not in ACTIVE_UPDATE_STATES or agent.platform not in AGENT_FILES):
        return None
    return {"request_id": agent.update_request_id, "release_id": agent.update_release_id,
            "manifest_path": f"/api/agents/{agent.platform}/manifest", "version": agent.update_version,
            "build": agent.update_build}


def agent_update_view(agent: WindowsAgent) -> dict[str, Any]:
    manifest = get_agent_manifest(agent.platform) if agent.platform in AGENT_FILES else None
    return {
        "capable": bool(agent.update_capable),
        "installed_version": agent.agent_version,
        "installed_build": agent.agent_build,
        "installed_release_id": agent.agent_release_id,
        "available_version": manifest["version"] if manifest else None,
        "available_build": manifest["build"] if manifest else None,
        "available_release_id": manifest["release_id"] if manifest else None,
        "available": bool(manifest and agent.update_capable and agent.agent_release_id != manifest["release_id"]),
        "request_id": agent.update_request_id,
        "target_version": agent.update_version,
        "target_build": agent.update_build,
        "status": agent.update_status,
        "error_code": agent.update_error_code,
        "requested_at": agent.update_requested_at,
        "updated_at": agent.update_updated_at,
    }
