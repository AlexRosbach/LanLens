# Custom dashboards

Enable **Settings → System → Features & advanced → Custom dashboards** to create saved,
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
- **Application i-doit catalog** — counts and filters for `present`, `missing`,
  `ambiguous` and `unknown` catalog membership, separate from the device's
  overall synchronization indicator.

## Filter behavior and limits

All rules are combined with AND. Text fields support exact matches, literal
substring/prefix/suffix matching, empty checks and a list of alternative values.
`is` and `is one of` compare complete values, including for installed application
names; use `contains` for a partial name. Substring/prefix/suffix matching and
installed-application name comparisons are case-insensitive. Exact and list
comparisons on other text fields preserve case. `%` and `_` are ordinary text
rather than wildcard operators. Negative rules also include devices where that
field or application observation is absent.

The catalog field supports `is`, `is_not` and `in`. A positive application-name
filter and a catalog-status filter must match the **same installation**: a device
with Firefox present and Chrome missing does not match Firefox + missing.
`is_not: missing` excludes a device if any matching application is missing.
Devices without a software observation do not match a catalog rule. The optional
catalog column counts unique application/version/architecture installations in
each state, including all current software on the device. Its API value is an
object such as `{"present": 12, "missing": 3, "ambiguous": 0, "unknown": 1}`.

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

Enable the REST API under Features and create a token with `inventory:read` in
Settings → API & integrations. Then use an HTTP Request node in n8n:

```text
GET https://lanlens.example/api/dashboards/<dashboard-id>/preview?limit=5000
Authorization: Bearer <token>
```

The response contains aggregate counts, the saved dashboard's selected column
keys, and `devices`. Each device has a `values` object containing the selected
columns. The same token can list dashboards with `GET /api/dashboards`.

The API never accepts SQL or arbitrary query expressions: saved filters use a
validated field/operator/value structure only.

`limit` is a result ceiling, not page size: this endpoint has no offset. Compare
`devices.length` with the returned `total`; if total exceeds 5,000, use narrower
saved filters and retrieve each partition. See the [API guide](rest-api.md),
[call reference](rest-api-reference.md) and [n8n examples](n8n-examples.md).
