# i-doit HTTPS and application matching

LanLens requires an `https://` URL for every authenticated i-doit request, including connection tests, catalog lookups and synchronization. HTTP is rejected before any API key, Basic credentials or session token is sent. DNS validation, pinned-IP connections, TLS SNI and the prohibition on redirects remain active.

## Certificate verification

Certificate and hostname verification is enabled by default. Prefer a certificate issued by a trusted internal or public CA; this is the correct permanent setup.

For an isolated installation using a self-signed or otherwise invalid certificate, **Settings → CMDB → i-doit → Connection** provides **Skip TLS certificate verification (insecure)**. This is a deliberate, i-doit-only opt-in: HTTPS is still required, but the certificate chain and hostname are not verified. The choice applies to tests, catalog lookups and syncs for this i-doit connection only; it does not change LanLens, VMware, agents or other outbound connections. Disable it again after installing the appropriate CA certificate.

If a trusted internal CA is available, add its public CA certificate to the container/host trust bundle and keep verification on. Never use HTTP as a workaround.

## Existing i-doit entries

When LanLens reconciles a category such as application assignments, it looks for existing rows with the same inventory identity (for example, the same application object). Exactly one matching row is updated in place. If several rows match, LanLens cannot tell which one it owns, so by default it skips that entry and reports it as `ambiguous` with the matching entry IDs.

**Settings → CMDB → i-doit → Allow LanLens to overwrite matching existing i-doit entries** (setting `idoit_overwrite_existing`, default off) resolves these duplicates, including manually maintained rows:

- LanLens updates one stable existing row (the one with the lowest entry ID) instead of creating another row or skipping the entry.
- The other duplicate rows are left untouched and are not deleted, because i-doit has no reliable marker for which rows LanLens owns.
- The option affects category rows only. It does not change the create-missing policy for objects.

Enable it when an i-doit tenant already contains duplicate, manually documented rows that LanLens should take over. Review manual notes in those rows first, because the observed values replace them.

## Application matching

In **Settings → CMDB → i-doit**, save the connection settings and use **Test application matching** with a detected application title. This is read-only and reports title candidates, object IDs, the resolved type/catalog size, status filtering and incomplete pagination; it does not create any object. Compare with the existing Application object in i-doit. A non-empty matching result establishes lookup, not a write. After a manual sync, inspect `application_resolution_counts`, `application_lookup`, `application_save_counts` and any read-back warning. The application relation is written to `C__CATG__APPLICATION` on the target host with a numeric `application` object ID, per the [official category documentation](https://kb.i-doit.com/en/basics/categories/application.html). The catalog queries use the documented [`cmdb.objects.read`](https://knowledgebase.i-doit.com/en/i-doit-add-ons/api/methods/v1/cmdb.objects.html) and [`cmdb.object_types`](https://knowledgebase.i-doit.com/en/i-doit-add-ons/api/methods/v1/cmdb.object_types.html) methods. Match-only remains the default. Do not enable create-missing just to work around an incomplete lookup.
