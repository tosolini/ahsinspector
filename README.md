# AHS Inspector `v0.2.0`

<p align="center">
  <a href="https://tosolini.github.io/ahsinspector/">
    <img src="docs/assets/readme-banner.svg" alt="AHS Inspector — Offline HPE Active Health System Analyzer" width="100%" />
  </a>
</p>

Self-hosted, offline-first web application, CLI, and native desktop app for inspecting **HPE Active Health System (`.ahs`)** diagnostic logs exported from **iLO 4, iLO 5, and iLO 6** servers — with optional **live SNMP reconciliation (`v1` / `v2c` / `v3`)** and **privacy-first AI Diagnostics**.

> Built for privacy-sensitive environments: uploaded `.ahs` files are parsed in ephemeral temporary storage and deleted immediately after analysis, with zero external network calls required.

**[Website & Downloads](https://tosolini.github.io/ahsinspector/)** · **[Desktop App Guide](docs/DESKTOP.md)** · **[GitHub Releases](https://github.com/tosolini/ahsinspector/releases/latest)**

---

## Architecture at a Glance

```mermaid
flowchart LR
    A[".ahs File Upload<br/>(iLO 4 / 5 / 6)"] --> B["Kaitai Struct Parser<br/>(ABJR · .zbb · Redfish)"]
    B --> C["Health Cockpit<br/>Event Explorer &amp; Inventory"]
    B --> D["Artifact Inspector<br/>&amp; JSON/Markdown Export"]
    E["Optional SNMP Check<br/>(v1 / v2c / v3)"] -. "Reversible Overlay" .-> C
    F["Optional Local AI<br/>(Ollama / Sanitized Payload)"] -. "Redacted Summary" .-> C
```

---

## Features

- **100% Dockerized, Hardened & Offline-First**: Multi-stage Docker build compiles [Kaitai Struct](https://kaitai.io/) definitions (`ahs.ksy`, `ahsbb.ksy`) into Python at image build time — no host dependencies needed. Both containers run as non-root users (`appuser` and unprivileged Nginx on Alpine) with strict HTTP security headers and a `connect-src 'self'` Content Security Policy.
- **Multi-Generation `.ahs` Support (iLO 4 / 5 / 6)**:
  - Parses proprietary `ABJR` containers (`0x00020200` and `0x00020300`), decompresses `.zbb` and `bcert.pkg` streams, and loads `ilo_boot_support` / `sys_boot_support` dictionaries.
  - Decodes **IML**, **IEL**, and **Security** logs across iLO 4 (`0x0d08`/`0x0d09`) and iLO 5/6 (`0x0d0b`–`0x0d1e`), plus **SMBIOS**, **IPMI FRU**, and compressed **Redfish JSON** inventory snapshots.
  - Resilient best-effort decoding: malformed or unrecognized binary blocks emit structured `parser_warnings` instead of crashing.
- **Interactive Web Dashboard**:
  - **Upload Dropzone** with real upload progress bar (supports large `.ahs` files up to `MAX_UPLOAD_MB`, default `250 MB`).
  - **Health Cockpit**: server banner with offline **Front & Rear** HPE/HP rack-elevation reference images (with click-to-inspect lightbox and generic `SERVER` placeholder fallback), 4 mutually exclusive clickable KPI cards (`Critical`, `Caution`, `Repaired`, `Informational`), and **Priority Fault Detection** grouping repeated active faults.
  - **Event Explorer**: full-text search, severity/source/class/state filters, chronological sorting, pagination, and expandable `raw_ref` details.
  - **Hardware & Firmware Inventory**: CPUs, DIMMs (with total RAM), Storage, Power/Thermal, NICs, PCIe Slots, and Firmware versions.
  - **Artifact Inspector**: inspect embedded files (`CUST_INFO.DAT`, `bcert.pkg`, `file.pkg`, `clist.pkg`, `counters.pkg`) as well as decompressed/decoded previews of `.zbb` black-box streams and dictionaries.
  - **Export**: download complete normalized **JSON** or localized **Markdown** reports from the compact `Export` menu.
- **Optional Live SNMP Check & Reconciliation Wizard (`iLO 4 / 5 / 6`)** *(disabled by default)*:
  - Disabled server-side by default (`ENABLE_SNMP_CHECK=false`).
  - Supports **SNMPv1**, **SNMPv2c**, and **SNMPv3** (`MD5`/`SHA`/`SHA-224`/`SHA-256`/`SHA-384`/`SHA-512` + `DES`/`AES-128`/`AES-192`/`AES-256`) using pure-Python `pysnmp` — credentials stay strictly in memory for the active session and are never persisted or exposed by `/api/health`.
  - Verified against real **iLO 4**, **iLO 5**, and **iLO 6** hardware (`CPQSINFO`, `CPQSM2`, `CPQHLTH`, `CPQSTDEQ`, `CPQIDA` including Smart Array `P408i-a SR Gen10` & `HPE MR408i-o Gen11`, `CPQNIC`, `CPQHOST` firmware table, and tail-fetched **IML** events).
  - 4-step Wizard compares static `.ahs` snapshot vs dynamic SNMP telemetry, highlighting **missing data**, **updated firmware/metadata**, **new IML events**, and **bidirectional status transitions (`Fail → OK` / `OK → Fail`)** as a reversible overlay directly in the **Health Cockpit** and **Priority Fault Detection**.
- **Internationalization (`en` / `it`)**: Full English and Italian UI, CLI, Markdown export, and AI prompt support (`DEFAULT_LOCALE=en` or `it`, plus live UI switcher).
- **Optional Privacy-First AI Diagnostics** *(disabled by default)*:
  - Disabled server-side by default (`ENABLE_AI_DIAGNOSTICS=false`).
  - Supports **local Ollama** or **OpenAI-compatible** APIs via `.env` or session-only UI overrides (API keys are never saved to disk).
  - Deterministic sanitizer removes `CUST_INFO.DAT` and masks serial numbers, hostnames, IPv4/IPv6, MAC addresses, UUIDs, and emails, with a live **Inspect payload before sending** viewer.

---

## Quick Start (Docker Compose)

1. *(Optional)* Copy the example environment file:
   ```bash
   cp .env.example .env
   ```

2. **Production** (uses pre-built public images from GitHub Container Registry):
   ```bash
   docker compose -f docker-compose.prod.yaml pull
   docker compose -f docker-compose.prod.yaml up -d
   ```
   *(You can pin a specific release tag via `IMAGE_TAG=v1.0.0 docker compose -f docker-compose.prod.yaml up -d`.)*

3. **Development** (local build with hot-reload for backend & Vite frontend):
   ```bash
   docker compose -f docker-compose.dev.yaml up --build -d
   ```

4. Open the web app:
   - **Web UI**: `http://localhost:3005`
   - **Backend API & Docs**: `http://localhost:8005/docs`

---

## CLI Usage (in Docker)

You can analyze local `.ahs` files placed in `./samples/` (mounted read-only as `/samples:ro`):

```bash
docker compose run --rm backend python -m app.parser.cli /samples/your_server.ahs --lang en -o /tmp/result.json
```

---

## Configuration (`.env`)

| Variable | Default | Description |
| --- | --- | --- |
| `DEFAULT_LOCALE` | `en` | Default language (`en` or `it`) |
| `SUPPORTED_LOCALES` | `en,it` | Enabled UI/API locales |
| `MAX_UPLOAD_MB` | `250` | Maximum `.ahs` upload size in MB (Nginx allows up to `300M`) |
| `ENABLE_AI_DIAGNOSTICS` | `false` | Server-side gate for `/api/ai/*` endpoints (`false` = HTTP `403`) |
| `AI_PROVIDER` | `ollama` | Default provider (`ollama` or `openai-compatible`) |
| `AI_BASE_URL` | `http://host.docker.internal:11434` | Default LLM endpoint base URL |
| `AI_ALLOWED_HOSTS` | *(empty)* | Optional comma-separated extra host allowlist for AI SSRF protection (`host.docker.internal`, `localhost`, `127.0.0.1`, `api.openai.com`, and `AI_BASE_URL` host are always allowed) |
| `AI_MODEL` | `llama3.1` | Default model identifier |
| `AI_API_KEY` | *(empty)* | Optional default API key (never exposed to `/api/health`) |
| `AI_MAX_EVENTS` | `40` | Max deduplicated faults sent to LLM |
| `AI_MAX_CHARS` | `12000` | Max JSON payload size sent to LLM |
| `ENABLE_SNMP_CHECK` | `false` | Server-side gate for `/api/snmp/*` endpoints (`false` = HTTP `403`) |
| `SNMP_COMMUNITY` | `public` | Default server-side SNMPv1/v2c fallback community (never exposed to `/api/health`) |
| `SNMP_ALLOWED_CIDRS` | *(empty)* | Empty allows RFC1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`); set CIDRs to restrict further |
| `SNMP_ALLOWED_HOSTS` | *(empty)* | Optional comma-separated extra hostnames/IPs explicitly allowed |
| `SNMP_BLOCKED_CIDRS` | *(empty)* | Comma-separated blocked CIDRs, or `ALL` to block every SNMP target |
| `SNMP_DEFAULT_PORT` | `161` | Default SNMP UDP port |
| `SNMP_TIMEOUT_SECONDS` | `3.0` | Default per-request SNMP timeout (seconds) |
| `SNMP_MAX_RETRIES` | `1` | Default SNMP retry count |
| `SNMP_MAX_WALK_ROWS` | `250` | Max rows returned per SNMP table / newest IML tail fetch |

### Enabling Optional Live SNMP Verification

1. Set `ENABLE_SNMP_CHECK=true` in `.env` (and optionally adjust `SNMP_ALLOWED_CIDRS` / `SNMP_BLOCKED_CIDRS` / `SNMP_COMMUNITY`).
2. Restart the stack:
   ```bash
   docker compose up -d --force-recreate
   ```
3. Upload an `.ahs` file, click **SNMP Check** in the top bar (or in the missing-data banner inside Health Cockpit), test the connection, run the comparison, and apply selected updates as a reversible `SNMP Live` overlay.

### Enabling Optional AI Diagnostics

1. Set `ENABLE_AI_DIAGNOSTICS=true` in `.env`.
2. If using local **Ollama** on the host, ensure Ollama is listening and reachable from Docker (`http://host.docker.internal:11434`).
3. Restart the stack:
   ```bash
   docker compose up -d --force-recreate
   ```
4. Open the **AI Diagnostics** tab after uploading an `.ahs` file, verify the redacted payload via **Inspect payload before sending**, and run the analysis.

---

## Running Tests (in Docker)

```bash
docker compose exec -T backend pytest -v
# or without running containers:
docker compose run --rm backend pytest -v
```

Real `.ahs` tests in `backend/tests/test_parser_samples.py` run automatically if `.ahs` files are present in `./samples/` and skip cleanly when `./samples/` is empty.

---

## Known Parser Limitations

- **iLO 4 (Gen8/Gen9)**: No Redfish JSON snapshots exist inside iLO 4 logs, so Storage and NIC sections remain empty from the `.ahs` file alone (CPUs, DIMMs, PSUs via IPMI FRU, PCIe Slots, Firmware, IML, and IEL are decoded). Enabling the optional **SNMP Check Wizard** retrieves live Smart Array storage, drives, NICs, firmware, and iLO version directly from the BMC. High-frequency legacy telemetry structs (`class_0x2f`) remain opaque raw counts.
- **iLO 5 / 6 without HPE AMS**: Depending on hardware/firmware, the `CPQNIC` SNMP table may return empty when HPE Agentless Management Service (AMS) is not installed on the host OS; the Wizard surfaces this cleanly as a non-fatal hint.
- **iLO 6 (Gen11)**: Newer artifacts (`HEALTH_FALLBACK_CONFIG.pkg`, `HEALTH_FALLBACK_HISTORY.pkg`, `eng_log_iml.pkg`) and `0x4c01` (`rde_text`) streams are surfaced in Artifact Inspector, while opaque telemetry structs are preserved without failing.
- **`ilo_firmware_version`**: On logs where SMBIOS Type 216 or Redfish Manager does not emit an explicit iLO firmware string, this field may be `null` while `ilo_generation` is still inferred accurately.

---

## Credits & License

- **License**: This project is licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [LICENSE](LICENSE).
- Container and Black-Box Kaitai Struct definitions (`backend/schemas/ahs.ksy`, `backend/schemas/ahsbb.ksy`) are derived from [`paladin-projects/ahsbb`](https://github.com/paladin-projects/ahsbb) (licensed under **GPL-3.0-or-later**, see [backend/schemas/LICENSE.ahsbb](backend/schemas/LICENSE.ahsbb)).
- Offline HPE/HP front & rear rack-elevation reference images in `frontend/public/server-images/` and metadata in `frontend/src/data/serverImageCatalog.json` are sourced from [`netbox-community/devicetype-library`](https://github.com/netbox-community/devicetype-library) (licensed under **CC0-1.0**). Refresh locally with:
  ```bash
  uv run --with pyyaml --with pillow python3 scripts/sync_netbox_images.py
  ```
- **Author**: Walter Tosolini ([Website](https://www.tosolini.info) · [GitHub](https://github.com/tosolini) · [LinkedIn](https://www.linkedin.com/in/waltertosolini/)).

### Disclaimer & Trademarks

AHS Inspector is an independent, personal open-source project and is **not** affiliated with, endorsed by, sponsored by, or officially connected with Hewlett Packard Enterprise Company (HPE) or any of its subsidiaries or affiliates. **HPE**, **ProLiant**, **iLO**, **Active Health System**, and **Smart Array** are trademarks or registered trademarks of Hewlett Packard Enterprise Development LP. All other product names, logos, and brands are the property of their respective owners and are used strictly for identification and compatibility purposes.
