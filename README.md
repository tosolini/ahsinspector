# AHS Inspector

Self-hosted, offline-first web application and CLI for inspecting **HPE Active Health System (`.ahs`)** diagnostic logs exported from **iLO 4, iLO 5, and iLO 6** servers.

> Built for privacy-sensitive environments: uploaded `.ahs` files are parsed in ephemeral temporary storage and deleted immediately after analysis, with zero external network calls required.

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
  - **Export**: download complete normalized **JSON** or localized **Markdown** reports.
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

- **iLO 4 (Gen8/Gen9)**: No Redfish JSON snapshots exist inside iLO 4 logs, so Storage and NIC sections remain empty (CPUs, DIMMs, PSUs via IPMI FRU, PCIe Slots, Firmware, IML, and IEL are decoded). High-frequency legacy telemetry structs (`class_0x2f`) remain opaque raw counts.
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
