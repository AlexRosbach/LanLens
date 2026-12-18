# Staggered agent reports

Many servers often share the same reporting time, for example every day at
05:00. LanLens keeps that schedule but does not let all of them report at once.

## How it works

1. An agent is due. It waits a short random time and asks LanLens for
   permission **before** it collects anything.
2. LanLens answers *go* or *wait*, with the number of seconds until the agent
   should ask again. The time depends on the position in the queue.
3. The agent collects and sends its inventory. The accepted report frees the
   place for the next agent.

Waiting does not move the schedule: an agent that reports at 05:40 is due again
at 05:00 the next day. **Sync now** and the first report after installation go
to the front of the queue.

The location of an agent is the segment that matches its IP address. If several
segments match, the smallest range counts. Agents without a matching segment,
for example outside the LAN, share one group. Locations take turns, so a large
site does not block a small one.

## Settings

**Settings → Automation → Agents** (administrators only). Changes apply to the next
request of each agent, without a restart.

| Setting | Default | Range |
|---|---|---|
| Let agents report one after another | on | on / off |
| Simultaneous reports, overall | 4 | 1–200 |
| Simultaneous reports per location | 2 | 1–200 |
| Random start delay | 30 seconds | 0–600 |
| Slot lifetime | 15 minutes | 5–60 |
| Longest retry delay | 30 minutes | 5–240 |

A segment can have its own limit under **Segments → Edit**. It replaces the
per-location value. The overall limit always applies as well.

The page estimates how long a full round takes:

`agents ÷ simultaneous reports × average duration of one report`

| Agents | Simultaneous reports | Duration at 1 minute per report |
|---|---|---|
| 100 | 4 | about 25 minutes |
| 2,000 | 4 | about 8 hours 20 minutes |
| 2,000 | 40 | about 50 minutes |

### Measured server load

Each CI run sends the reports of 2,000 agents back to back, 40 at a time, with 700
packages per report, on a standard GitHub runner. All reports are
accepted with each database. The range covers several runs:

| Database | Reports per second | Agent overview and health check (95 %) |
|---|---|---|
| SQLite | 23–26 | 1.2 s |
| MariaDB 11.8 | 17–24 | 0.2 s |
| PostgreSQL 17 | 24–29 | 0.2 s |

A real round with 40 simultaneous reports and one minute per report produces
less than one report per second. The LanLens server is therefore not the limit;
your own hardware and the first days with real data decide. The pages stay more
responsive with an external database, see
[External Database](documentation.md#external-database-mariadb--postgresql).

### Choosing the limits

For large installations raise both limits, because most agents are often in one
segment, and set the random start delay to 120 seconds or more.

## Failures

- **LanLens is not reachable or the report fails:** the agent tries again on the
  same day. The delay starts at about one minute and doubles up to the
  configured limit.
- **An agent crashes while reporting:** its place is freed when the slot lifetime
  ends. The agent is listed under **Report failed**.
- **LanLens restarts:** the queue is stored in the database and continues.
- **The registration was revoked or the report is rejected as invalid:** the
  agent keeps its normal schedule, because repeating would not help.

## Older versions

| Agent | Server | Behaviour |
|---|---|---|
| 1.8.0 or later | 1.8.0 or later | Staggered |
| older | 1.8.0 or later | Reports directly at its time; listed as **Not queue-capable** |
| 1.8.0 or later | older | Reports directly at its time |

Update the agents under **Deep Scan → Agents**, see
[Agent updates](agent-updates.md).

## Agent API

Both routes use the existing agent credential.

```
POST /api/agents/report-slot          {"reason": "scheduled", "ip_addresses": ["10.0.0.5"]}
→ {"decision": "go", "lease_id": "…", "lease_seconds": 900}
→ {"decision": "wait", "retry_after_seconds": 240, "position": 37}

POST /api/agents/report-slot/release  {"lease_id": "…", "result": "failed"}
```

`GET /api/agents/overview?view=waiting` returns the state shown on the settings
page for signed-in users.
