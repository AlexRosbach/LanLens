"""Run by CI: 2,000 agents report over real HTTP while the UI API stays in use (#196).

Prints throughput and response times for the database in DATABASE_URL or DB_PATH.
Reports are sent back to back, so this is the busiest possible round: collecting
the inventory on the servers, which normally takes most of the time, is left out.
"""
import os
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import uvicorn

from backend.database import Base, SessionLocal, engine
from backend.main import app
from backend.models import AgentReportSlot, Device, WindowsAgent
from backend.routers.agents import _sha256
from backend.services import agent_queue

AGENTS = int(os.environ.get("LOAD_AGENTS", "2000"))
PARALLEL = 40
PORT = 18765


def mac(index):
    return "02:10:%02X:%02X:%02X:%02X" % tuple(index.to_bytes(4, "big"))


def percentile(values, share):
    return sorted(values)[min(len(values) - 1, int(len(values) * share))] * 1000


Base.metadata.create_all(engine)
with SessionLocal() as db:
    agent_queue.save_settings(db, agent_queue.ReportingSettings(max_overall=PARALLEL, max_per_location=PARALLEL))
    for index in range(1, AGENTS + 1):
        db.add(WindowsAgent(agent_id=f"load-{index}", secret_hash=_sha256(f"load-{index}.secret-{index}"), platform="linux",
                            device=Device(mac_address=mac(index), hostname=f"load-{index}", ip_address="192.0.2.10")))
    db.commit()

# lifespan off: network discovery is not part of this measurement.
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT, lifespan="off", log_level="warning", access_log=False))
threading.Thread(target=server.run, daemon=True).start()
while not server.started:
    time.sleep(0.05)

software = [{"name": f"package-{index}", "version": f"1.{index}.0-1ubuntu1", "publisher": "Example"} for index in range(700)]
findings = [{"finding_type": "service", "key": f"service-{index}", "value": "active " + "x" * 300} for index in range(25)]
slot_times, report_times, ui_times, waits, failures = [], [], [], [], []
finished = threading.Event()


def agent(index):
    headers = {"Authorization": f"Bearer load-{index}.secret-{index}"}
    with httpx.Client(base_url=f"http://127.0.0.1:{PORT}", headers=headers, timeout=60) as client:
        while True:
            started = time.perf_counter()
            answer = client.post("/api/agents/report-slot", json={"reason": "scheduled", "ip_addresses": ["192.0.2.10"]})
            slot_times.append(time.perf_counter() - started)
            if answer.status_code != 200:
                failures.append(answer.text[:200])
                return
            if answer.json()["decision"] == "go":
                break
            waits.append(1)
            time.sleep(0.2)
        started = time.perf_counter()
        answer = client.post("/api/agents/report", json={
            "sequence": 1, "hostname": f"load-{index}", "primary_mac": mac(index), "ip_addresses": ["192.0.2.10"],
            "platform": "linux", "os_info": "Ubuntu 24.04", "kernel_version": "6.8", "software": software, "findings": findings})
        report_times.append(time.perf_counter() - started)
        if answer.status_code != 200:
            failures.append(answer.text[:200])


def user_interface():
    """What the pages need while the reports arrive."""
    while not finished.is_set():
        started = time.perf_counter()
        with SessionLocal() as db:
            agent_queue.overview(db)
        httpx.get(f"http://127.0.0.1:{PORT}/api/health", timeout=60).raise_for_status()
        ui_times.append(time.perf_counter() - started)
        finished.wait(0.5)


observer = threading.Thread(target=user_interface)
observer.start()
begin = time.perf_counter()
with ThreadPoolExecutor(PARALLEL) as pool:
    list(pool.map(agent, range(1, AGENTS + 1)))
duration = time.perf_counter() - begin
finished.set()
observer.join()
with SessionLocal() as db:
    accepted = db.query(WindowsAgent).filter(WindowsAgent.agent_id.like("load-%"), WindowsAgent.last_sequence == 1).count()
    left = db.query(AgentReportSlot).count()
server.should_exit = True
print(f"LOAD {engine.dialect.name}: {accepted}/{AGENTS} reports in {duration:.0f} s = {accepted / duration:.1f} per second; "
      f"report median {statistics.median(report_times) * 1000:.0f} ms, p95 {percentile(report_times, .95):.0f} ms; "
      f"slot p95 {percentile(slot_times, .95):.0f} ms; overview and health p95 {percentile(ui_times, .95):.0f} ms; "
      f"waits {len(waits)}, failures {len(failures)}")
assert not failures, failures[:3]
assert accepted == AGENTS and left == 0
