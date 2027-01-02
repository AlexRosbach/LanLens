# Certificates and cryptographic inventory

LanLens collects the certificates of your servers and shows which ones expire,
where they are used and which algorithms are in use. Turn it on under
**Settings → Features → Certificates and encryption**.

## Where certificates come from

| Source | What is read |
|---|---|
| Windows agent, WinRM scan | Certificate stores of the computer: *Personal* (`My`), *Web Hosting*, *Remote Desktop* |
| Linux agent, SSH scan | `*.pem`, `*.crt`, `*.cer` and `*.cert` in the usual directories, such as `/etc/ssl`, `/etc/letsencrypt/live`, nginx, Apache, databases and `/opt/certs`. Trusted authorities in `/etc/ssl/certs` and files with more than eight certificates are left out |
| TLS ports | The certificate, protocol and cipher an open port offers during the handshake |

- **Private keys are never read.** For Windows, LanLens only records whether a
  key exists. On Linux, only public certificate blocks leave the device.
- Agents report certificates from version 1.8.1 on. Update them under
  **Deep Scan → Agents**.
- When a directory or store cannot be read, its last known certificates keep
  their original observation dates and expiry reminders. The device page names
  the affected locations. A complete empty report clears the local inventory.
- TLS ports are taken from the latest port scan. Services that switch to TLS
  later (STARTTLS, for example SMTP on port 25) are not checked.

**Certificates → Check TLS ports** starts a check. It can also run once a day
(**Settings** on the same page). Each run processes all eligible ports in
batches of 256. If a port stops answering, the last known certificate remains
visible with a warning. A failed check never advances the last successful
observation date. For older failed checks without a reliable date it stays
unknown until the next successful handshake.

A certificate that a device stores and also offers on a port is one row. The
device page has its own **Certificates** tab, which works without the overview.

## Reminders

Off by default. LanLens sends one notification per certificate 30 days before,
7 days before and after it expires. Certificate authorities are left out.

## Transfer to i-doit

Certificates of checked services are transferred as before. Turn on **Transfer
all certificates to i-doit** on the Certificates page to add those found on the
device. The export includes all eligible records, including those from older
service checks. Existing entries are recognized by thumbprint, or by name and date if
they were written by an older version. A renewed certificate is a new entry.

## Encryption (CBOM)

**Certificates → Encryption** lists keys, signatures, protocols, ciphers and
installed crypto libraries with the devices using them. It marks:

- keys that are too short (RSA below 2048 bits, curves below 224 bits)
- SHA-1 and MD5 signatures
- SSL, TLS 1.0 and TLS 1.1, and weak ciphers
- keys that are not safe against quantum computers. This is information for
  planning, not an error

**Export CBOM** writes a CycloneDX 1.6 file.

LanLens sees certificates, TLS ports and installed packages. It does not
analyze programs: encryption inside an application, on ports without TLS, in
VPNs or in SSH does not appear. A port is recorded with the protocol it chose
together with LanLens, not with every protocol it would accept. **Missing data**
lists devices without a source.
