# Custom dashboards

Enable **Settings → Features → Custom dashboards** to create saved,
filter-driven device dashboards. Filters are evaluated server-side against the
documented device inventory fields. A dashboard can choose its own list columns
and return between 1 and 5,000 matching devices.

The saved-dashboard strip keeps the currently selected operational view visible
above its filter builder and result table. The screenshot uses only sanitized
documentation addresses and example inventory.

![Custom dashboards with saved production-server view](screenshots/lanlens-custom-dashboards.png)

Supported special fields include:

- **i-doit SYSID** — the SYSID stored on the linked LanLens device.
- **Installed application** — software from the latest successful Deep Scan or
  inventory-agent software observation.

## Filter behavior and limits

All rules are combined with AND. Text fields support exact matches, literal
substring/prefix/suffix matching, empty checks and a list of alternative values.
`is` and `is one of` compare complete values, including for installed application
names; use `contains` for a partial name. Substring/prefix/suffix matching and
installed-application name comparisons are case-insensitive. Exact and list
comparisons on other text fields preserve case. `%` and `_` are ordinary text
rather than wildcard operators. Negative rules also include devices where that
field or application observation is absent.

Numeric fields accept integer comparisons and comma-separated integer lists.
Date fields accept date/time comparisons, with the editor displaying local time
and sending UTC timestamps. Boolean fields accept only `is` and `is not`.
Empty checks on numeric and date fields mean a missing value, not zero or an
empty string. The normal vendor field uses a manual manufacturer override when
one exists.

Each dashboard or saved filter supports at most 30 rules, each list rule at most
100 values, and each dashboard at most 20 additional columns. The API validates
field, operator and value combinations both when saving and when previewing;
invalid rules return HTTP 422 and are not persisted.

## Read-only API (n8n)

LanLens' persistent API token can read a saved dashboard. Configure a token of
at least 32 characters with `LANLENS_API_TOKEN` and keep
`LANLENS_API_TOKEN_READ_ONLY=true` (the default). Then use an HTTP Request node
in n8n:

```text
GET https://lanlens.example/api/dashboards/<dashboard-id>/preview?limit=5000
Authorization: Bearer <LANLENS_API_TOKEN>
```

The response contains aggregate counts, the saved dashboard's selected column
keys, and `devices`. Each device has a `values` object containing the selected
columns. The same token can list dashboards with `GET /api/dashboards`.

The API never accepts SQL or arbitrary query expressions: saved filters use a
validated field/operator/value structure only.
