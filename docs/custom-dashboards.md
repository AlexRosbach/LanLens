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
