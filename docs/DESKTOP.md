# AHS Inspector — Stand-Alone Desktop App

AHS Inspector offers an optional **release-only stand-alone desktop application** built with **Tauri v2** and a bundled **Python 3.15** backend sidecar (PyInstaller `--onedir`).

The Docker deployment remains the primary supported mode and is unchanged. The desktop app reuses the exact same React/TypeScript frontend and FastAPI backend with no external runtime dependencies required on the user's machine.

---

## Supported Platforms

| OS | Architecture | Formats |
| --- | --- | --- |
| **macOS** | Apple Silicon (`arm64` / `aarch64-apple-darwin`) **only** | `.dmg` |
| **Windows** | `x64` (`x86_64-pc-windows-msvc`) | `.msi`, NSIS `.exe` |
| **Linux** | `x86_64` (`x86_64-unknown-linux-gnu`) | `.deb`, `.AppImage`, `.rpm` |

> **Linux glibc note:** Linux release builds are compiled on `ubuntu-22.04` (glibc 2.35) for broad compatibility with modern distributions (Ubuntu 22.04+, Debian 12+, Fedora, RHEL 9+). Older distributions with glibc < 2.35 should use the Docker deployment instead.

---

## Architecture

```text
┌──────────────────────────────────────────────────────────┐
│  Tauri v2 Shell (Rust, src-tauri/)                       │
│  • Picks free ephemeral port on 127.0.0.1:0              │
│  • Generates 256-bit CSPRNG session token                │
│  • Spawns PyInstaller --onedir sidecar with piped stdin  │
│  • Polls GET /api/health with X-AHS-Token (20s timeout)  │
│  • Exposes IPC: get_runtime_config, save_file            │
│  • Kills & waits sidecar on app exit (stdin EOF guard)   │
└───────────────────────────┬──────────────────────────────┘
                            │ loopback HTTP + X-AHS-Token
┌───────────────────────────▼──────────────────────────────┐
│  Python 3.15 FastAPI Sidecar (ahs-backend[.exe])         │
│  • Env: AHS_HOST=127.0.0.1, AHS_PORT, AHS_SESSION_TOKEN  │
│  • Env: AHS_DESKTOP_MODE=1                               │
│  • AI Diagnostics & SNMP default to disabled             │
│  • Auto-exits when stdin pipe reaches EOF                │
│  • In-app Desktop Settings toggle via /api/desktop/settings
└──────────────────────────────────────────────────────────┘
```

### Key Security & Privacy Details

- **Loopback-only & authenticated:** The sidecar binds strictly to `127.0.0.1` on an ephemeral port and rejects all `/api/*` requests missing the per-launch `X-AHS-Token` header (`401 Unauthorized`).
- **Strict offline-first CSP:** The WebView Content Security Policy mirrors `frontend/security-headers.conf`, relaxing only `connect-src` to allow `'self' http://127.0.0.1:*`.
- **Safe defaults:** `ENABLE_AI_DIAGNOSTICS` and `ENABLE_SNMP_CHECK` start as `false`. Users can toggle them for the current session from the in-app **Desktop Settings** dialog; changes are kept strictly in memory and reset on relaunch.
- **Native drag-and-drop compatibility:** `dragDropEnabled` is set to `false` in `src-tauri/tauri.conf.json` so the existing HTML upload dropzone works identically to the web app.
- **Native file export:** Report downloads use `tauri-plugin-dialog` (`save_file` IPC command) for a native OS Save dialog.
- **No orphan processes:** Keeping the sidecar's `stdin` pipe open ensures the backend terminates automatically on EOF if the parent Tauri process exits unexpectedly, in addition to explicit cleanup on `RunEvent::ExitRequested` / `RunEvent::Exit`.

---

## Unsigned Build Warnings

Release binaries are currently **unsigned** (no Apple Developer ID or Windows EV code-signing certificate).

### macOS (Gatekeeper)

On first launch, macOS may report that the app *"is damaged and can't be opened"* or *"cannot be verified"*. Remove the quarantine attribute after moving `AHS Inspector.app` to `/Applications`:

```bash
xattr -cr "/Applications/AHS Inspector.app"
```

### Windows (SmartScreen)

Windows Defender SmartScreen may show *"Windows protected your PC"*. Click **More info** → **Run anyway** if you trust the downloaded release from this repository's official GitHub Releases page.

### Linux

For `.AppImage`, mark the file executable before launching:

```bash
chmod +x AHS-Inspector*.AppImage
./AHS-Inspector*.AppImage
```

---

## Release Build Process

Desktop builds are **release-only** and produced by [`.github/workflows/desktop-release.yml`](../.github/workflows/desktop-release.yml):

- **Triggers:** `push` of semver tags (`v*.*.*`) and manual `workflow_dispatch`.
- **Matrix:** Native runners for `macos-latest` (`aarch64-apple-darwin`), `windows-latest` (`x86_64-pc-windows-msvc`), and `ubuntu-22.04` (`x86_64-unknown-linux-gnu`).
- **Pipeline steps per OS:**
  1. Build the frontend (`npm ci && npm run build` in `frontend/`).
  2. Install Java + Kaitai Struct Compiler (`ksc` `0.11`) and Python `3.15` dependencies from `backend/requirements-desktop.txt`.
  3. Build the `--onedir` sidecar into `src-tauri/resources/sidecar` via `python backend/build_sidecar.py --out src-tauri/resources/sidecar`.
  4. Run an automated smoke test against the compiled sidecar:
     - Verifies `GET /api/health` returns `401` without `X-AHS-Token`.
     - Verifies `GET /api/health` returns `200` with `desktop_mode: true`, `ai_enabled: false`, `snmp_enabled: false`.
     - Verifies `POST /api/desktop/settings` toggles AI/SNMP on and restores them off.
     - Closes `stdin` and asserts clean exit within 5 seconds.
  5. Build the unsigned Tauri bundle (`npx @tauri-apps/cli@^2 build --target <rust_target>`).
  6. Upload workflow artifacts and (on `v*.*.*` tags) attach installers to the GitHub Release.

---

## Local Development Notes

Prerequisites (not required if you only use Docker):

- **Rust** (`rustup`, stable toolchain) and platform Tauri v2 prerequisites (see [Tauri v2 docs](https://v2.tauri.app/start/prerequisites/)).
- **Node.js 22+** and `npm`.
- **Python 3.15** and **Java + Kaitai Struct Compiler (`ksc` 0.11)**.

Build the sidecar and run the desktop app locally:

```bash
# 1. Build frontend
cd frontend && npm ci && npm run build && cd ..

# 2. Build Python sidecar (--onedir) into src-tauri/resources/sidecar/
pip install -r backend/requirements-desktop.txt
python backend/build_sidecar.py --out src-tauri/resources/sidecar

# 3. Build or run Tauri app
npx --yes @tauri-apps/cli@^2 dev
# or for a release bundle:
npx --yes @tauri-apps/cli@^2 build
```

On macOS/Linux, the sidecar binary must be at `src-tauri/resources/sidecar/ahs-backend`. On Windows, it must be at `src-tauri/resources/sidecar/ahs-backend.exe`.

---

## License Compliance (AGPL-3.0-or-later)

AHS Inspector is licensed under **AGPL-3.0-or-later** (see [`LICENSE`](../LICENSE)). The desktop bundle distributes both the Tauri shell and the Python backend sidecar as a single package; complete corresponding source code is available in this repository.
