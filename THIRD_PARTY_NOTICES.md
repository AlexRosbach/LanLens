# Third-Party Notices

LanLens itself is licensed under the MIT License. Dependencies keep their own
licenses, and those terms matter when distributing source archives, packaged
builds or Docker images.

## Direct Dependency License Matrix

### Backend

| Dependency | Reported license | Use in LanLens | Notes |
|---|---|---|---|
| FastAPI | MIT | API framework | Permissive |
| Uvicorn | BSD-3-Clause | ASGI server | Permissive |
| SQLAlchemy | MIT | Database ORM | Permissive |
| psycopg and psycopg-binary | LGPL-3.0-only | PostgreSQL driver; the binary package bundles libpq (PostgreSQL License) and OpenSSL (Apache-2.0) | Weak copyleft; preserve notices and allow replacement/modification of the library when distributing bundled forms |
| PyMySQL | MIT | MariaDB / MySQL driver | Permissive |
| PyJWT | MIT | HMAC session JWTs; RS256 validation of Microsoft Entra ID tokens | Permissive; RS256 uses the `cryptography` extra |
| defusedxml | Python-2.0 | Safe parsing of nmap XML output | Permissive |
| bcrypt | Apache-2.0 | Password hashing | Permissive |
| python-nmap | GPL-3.0 | Per-device port scanning wrapper | Copyleft; preserve license notices and source availability when redistributing bundled builds |
| scapy | GPL-2.0-only | ARP scanning, DHCP monitor and passive discovery packet parsing | Copyleft; preserve license notices and source availability when redistributing bundled builds |
| manuf | Apache-2.0 or GPL-3.0 | MAC vendor lookup data | Use under Apache-2.0 terms for LanLens distribution |
| httpx | BSD-3-Clause | HTTP client | Permissive |
| APScheduler | MIT | Background jobs | Permissive |
| python-multipart | Apache-2.0 | Multipart form parsing | Permissive |
| netifaces | MIT | Network interface discovery | Permissive |
| websockets | BSD-3-Clause | WebSocket support | Permissive |
| Pydantic | MIT | Data validation | Permissive |
| pydantic-settings | MIT | Settings management | Permissive |
| Paramiko | LGPL-2.1 | SSH-related connectivity support | Weak copyleft; preserve notices and allow replacement/modification of the library when distributing bundled forms |
| pywinrm | MIT | Windows remote management | Permissive |
| ldap3 | LGPL-3.0-or-later | Optional LDAP / Active Directory sign-in | Weak copyleft; preserve notices and allow replacement/modification of the library when distributing bundled forms |

### Frontend

The direct frontend runtime dependencies are permissively licensed:

| Dependency | Reported license |
|---|---|
| axios | MIT |
| date-fns | MIT |
| React | MIT |
| React DOM | MIT |
| react-hot-toast | MIT |
| react-router-dom | MIT |
| Zustand | MIT |

The direct frontend development dependencies are permissively licensed:

| Dependency | Reported license |
|---|---|
| @playwright/test | Apache-2.0 |
| @types/react | MIT |
| @types/react-dom | MIT |
| @vitejs/plugin-react | MIT |
| autoprefixer | MIT |
| postcss | MIT |
| tailwindcss | MIT |
| TypeScript | Apache-2.0 |
| Vite | MIT |

### MCP companion

The optional LanLens MCP companion is distributed as a separate image and
Claude Desktop bundle. Its direct runtime dependencies are permissively
licensed:

| Dependency | Reported license | Use in LanLens MCP |
|---|---|---|
| @modelcontextprotocol/server | Apache-2.0 | MCP server, tools, resources, and stdio/HTTP protocol handling |
| @modelcontextprotocol/node | Apache-2.0 | Node HTTP transport adapter and request guards |
| @hono/node-server | MIT | Node adapter used by the MCP transport stack |
| @opentelemetry/api | Apache-2.0 | Tracing interface required by the MCP SDK; LanLens configures no exporter |
| Zod | MIT | Tool input validation and generated JSON schemas |

The MCP development and packaging dependencies are also permissive:
`@modelcontextprotocol/client` (Apache-2.0), `@anthropic-ai/mcpb` (MIT),
esbuild (MIT), TypeScript (Apache-2.0), and `@types/node` (MIT).

The AXFR integration directly uses `dnspython` (ISC), which is already present
as a runtime dependency of the existing `pydantic[email]` installation.

## Redistribution Checklist

- Keep the LanLens MIT license text with source and binary distributions.
- Keep third-party package metadata and license files in packaged builds and
  container images.
- For GPL/LGPL dependencies bundled into images or installers, provide the
  corresponding dependency source or a clear written source offer according to
  the relevant license terms.
- Do not replace this notice with a blanket "all dependencies are permissive"
  statement; LanLens intentionally includes GPL/LGPL dependencies for network
  discovery features.
- Re-check this file whenever adding, replacing or upgrading dependencies.
