use serde::Serialize;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{Manager, RunEvent, State};
use tauri_plugin_dialog::DialogExt;

const HEALTH_TIMEOUT: Duration = Duration::from_secs(20);
const HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(150);

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeConfig {
    pub api_base_url: String,
    pub session_token: String,
    pub is_desktop: bool,
}

struct SidecarState {
    child: Mutex<Option<Child>>,
    stdin: Mutex<Option<ChildStdin>>,
}

impl SidecarState {
    fn shutdown(&self) {
        // Close stdin pipe first so the sidecar sees EOF and can exit cleanly.
        if let Ok(mut guard) = self.stdin.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

impl Drop for SidecarState {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn pick_free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to bind ephemeral localhost port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read bound port: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

fn generate_session_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| format!("Failed to generate session token: {e}"))?;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn sidecar_executable_name() -> &'static str {
    if cfg!(windows) {
        "ahs-backend.exe"
    } else {
        "ahs-backend"
    }
}

fn resolve_sidecar_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let exe_name = sidecar_executable_name();
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(resource_dir) = app.path().resource_dir() {
        candidates.push(resource_dir.join("resources").join("sidecar").join(exe_name));
        candidates.push(resource_dir.join("sidecar").join(exe_name));
    }

    if cfg!(debug_assertions) {
        candidates.push(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("resources")
                .join("sidecar")
                .join(exe_name),
        );
    }

    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("Backend sidecar executable '{exe_name}' not found in app resources"))
}

fn spawn_sidecar(exe_path: &Path, port: u16, token: &str) -> Result<(Child, ChildStdin), String> {
    let mut cmd = Command::new(exe_path);
    cmd.env("AHS_HOST", "127.0.0.1")
        .env("AHS_PORT", port.to_string())
        .env("AHS_SESSION_TOKEN", token)
        .env("AHS_DESKTOP_MODE", "1")
        .env("ENABLE_AI_DIAGNOSTICS", "false")
        .env("ENABLE_SNMP_CHECK", "false")
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    if let Some(parent) = exe_path.parent() {
        cmd.current_dir(parent);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch sidecar '{}': {e}", exe_path.display()))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Failed to capture sidecar stdin pipe".to_string())?;

    Ok((child, stdin))
}

fn wait_for_backend(
    child: &mut Child,
    port: u16,
    token: &str,
    timeout: Duration,
) -> Result<(), String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|e| format!("Failed to create HTTP client for health check: {e}"))?;

    let url = format!("http://127.0.0.1:{port}/api/health");
    let deadline = Instant::now() + timeout;

    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("Backend sidecar exited prematurely with status: {status}"));
        }

        if let Ok(resp) = client.get(&url).header("X-AHS-Token", token).send() {
            if resp.status().is_success() {
                return Ok(());
            }
        }

        std::thread::sleep(HEALTH_POLL_INTERVAL);
    }

    Err(format!(
        "Timed out waiting for backend sidecar health check at {url} after {}s",
        timeout.as_secs()
    ))
}

#[tauri::command]
fn get_runtime_config(config: State<'_, RuntimeConfig>) -> RuntimeConfig {
    config.inner().clone()
}

#[tauri::command]
async fn save_file(
    app: tauri::AppHandle,
    filename: String,
    content: String,
) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let safe_name = Path::new(&filename)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .unwrap_or("report.txt");

        let maybe_path = app
            .dialog()
            .file()
            .set_file_name(safe_name)
            .blocking_save_file();

        let Some(file_path) = maybe_path else {
            return Ok(false);
        };

        let path = file_path
            .into_path()
            .map_err(|e| format!("Invalid save path: {e}"))?;

        std::fs::write(&path, content.as_bytes())
            .map_err(|e| format!("Failed to write file '{}': {e}", path.display()))?;

        Ok(true)
    })
    .await
    .map_err(|e| format!("Save dialog task failed: {e}"))?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![get_runtime_config, save_file])
        .setup(|app| {
            let port = pick_free_port().map_err(std::io::Error::other)?;
            let token = generate_session_token().map_err(std::io::Error::other)?;
            let sidecar_path = resolve_sidecar_path(app.handle()).map_err(std::io::Error::other)?;

            let (mut child, stdin) =
                spawn_sidecar(&sidecar_path, port, &token).map_err(std::io::Error::other)?;

            if let Err(err) = wait_for_backend(&mut child, port, &token, HEALTH_TIMEOUT) {
                drop(stdin);
                let _ = child.kill();
                let _ = child.wait();
                return Err(std::io::Error::other(err).into());
            }

            let config = RuntimeConfig {
                api_base_url: format!("http://127.0.0.1:{port}"),
                session_token: token,
                is_desktop: true,
            };

            app.manage(config);
            app.manage(SidecarState {
                child: Mutex::new(Some(child)),
                stdin: Mutex::new(Some(stdin)),
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building AHS Inspector desktop application");

    app.run(|app_handle, event| {
        if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
            if let Some(state) = app_handle.try_state::<SidecarState>() {
                state.shutdown();
            }
        }
    });
}
