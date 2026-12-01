# i-doit HTTPS and application matching

## HTTPS (issue #141)

LanLens requires HTTPS with certificate and hostname verification for every authenticated i-doit request, including connection tests, catalog lookups and synchronization. Set the actual HTTPS endpoint (for example `https://cmdb.example.test/idoit`) and JSON-RPC path. HTTP is rejected before any API key, Basic credentials or session token is sent. There is no HTTPS-to-HTTP fallback or option to skip certificate verification. DNS validation, pinned-IP connections, TLS SNI and the prohibition on redirects remain active.

### Migrate an existing connection

If an older development build used HTTP or skipped certificate verification, those legacy settings no longer enable an exception. Configure HTTPS on i-doit or its reverse proxy, set the HTTPS URL in LanLens, and correct the certificate's hostname and chain. Requests fail until the connection passes these checks. Existing URL and credential settings are retained so you can update them in Settings → CMDB/i-doit.

For an internal CA:

1. Prepare a **combined PEM CA bundle** containing the public roots and your internal issuing CA certificates. Do not include private keys.
2. Mount that bundle read-only into the LanLens backend container, for example at `/etc/lanlens/ca-bundle.pem`.
3. Set `SSL_CERT_FILE=/etc/lanlens/ca-bundle.pem` for that container and restart it.
4. Run **Test connection** with the real HTTPS URL. If validation still fails, correct the hostname, missing intermediates, certificate validity or trust bundle; do not disable verification.

The combined bundle is the backend process trust store, so retain the public roots needed by its other HTTPS integrations. A TLS failure is reported as `tls_verification` without including API credentials.

## Diagnose application matching

In Settings → CMDB/i-doit, save the connection settings and use **Test application matching** with a detected application title. This is read-only and reports title candidates, object IDs, the resolved type/catalog size, status filtering and incomplete pagination; it does not create any object. Compare with the existing Application object in i-doit. A non-empty matching result establishes lookup, not a write. After a manual sync, inspect `application_resolution_counts`, `application_lookup`, `application_save_counts` and any read-back warning. The application relation is written to `C__CATG__APPLICATION` on the target host with a numeric `application` object ID, per the [official category documentation](https://kb.i-doit.com/en/basics/categories/application.html). The catalog queries use the documented [`cmdb.objects.read`](https://knowledgebase.i-doit.com/en/i-doit-add-ons/api/methods/v1/cmdb.objects.html) and [`cmdb.object_types`](https://kb.i-doit.com/en/i-doit-add-ons/api/methods/v1/cmdb.object_types.html) methods. Match-only remains the default. Do not enable create-missing just to work around an incomplete lookup.
