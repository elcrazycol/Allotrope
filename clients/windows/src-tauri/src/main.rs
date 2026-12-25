#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::time::Duration;

use serde_json::Value;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Manager, WindowEvent,
};

#[cfg(windows)]
const PIPE_NAME: &str = r"\\.\pipe\allotrope-helper";

#[tauri::command]
async fn helper_call(request: Value) -> Result<Value, String> {
    pipe_request(request).await
}

#[cfg(windows)]
async fn pipe_request(request: Value) -> Result<Value, String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::ClientOptions;

    let exchange = async {
        let mut last_error: Option<std::io::Error> = None;
        let mut client = None;
        for _ in 0..12 {
            match ClientOptions::new().open(PIPE_NAME) {
                Ok(stream) => {
                    client = Some(stream);
                    break;
                }
                Err(e) => {
                    let code = e.raw_os_error().unwrap_or(0);
                    // ERROR_FILE_NOT_FOUND (service not installed) or
                    // ERROR_PIPE_BUSY (all instances momentarily busy).
                    last_error = Some(e);
                    if code != 2 && code != 231 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            }
        }
        let client = client.ok_or_else(|| {
            let detail = last_error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "неизвестная ошибка".to_string());
            format!("Помощник Allotrope не запущен ({detail})")
        })?;

        let (read_half, mut write_half) = tokio::io::split(client);
        let mut line = serde_json::to_string(&request).map_err(|e| e.to_string())?;
        line.push('\n');
        write_half
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("Ошибка записи в помощник: {e}"))?;
        write_half.flush().await.ok();

        let mut reader = BufReader::new(read_half);
        let mut response = String::new();
        let n = reader
            .read_line(&mut response)
            .await
            .map_err(|e| format!("Ошибка чтения ответа помощника: {e}"))?;
        if n == 0 {
            return Err("Пустой ответ помощника".to_string());
        }
        serde_json::from_str(&response).map_err(|e| format!("Некорректный ответ помощника: {e}"))
    };

    tokio::time::timeout(Duration::from_secs(20), exchange)
        .await
        .map_err(|_| "Помощник не ответил вовремя".to_string())?
}

#[cfg(not(windows))]
async fn pipe_request(_request: Value) -> Result<Value, String> {
    Err("Клиент Allotrope для Windows работает только на Windows".to_string())
}

#[tauri::command]
fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Windows".to_string())
}

#[tauri::command]
fn app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

fn find_bundle_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = app.path().resource_dir() {
        dirs.push(dir.join("resources"));
        dirs.push(dir);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
            dirs.push(parent.join("resources"));
        }
    }
    for dir in dirs {
        let atp = dir.join("atp.exe");
        let dll = dir.join("wintun.dll");
        let script = dir.join("install-helper.ps1");
        if atp.is_file() && dll.is_file() && script.is_file() {
            return Ok(dir);
        }
    }
    Err("Не найдены файлы помощника (atp.exe, wintun.dll, install-helper.ps1)".to_string())
}

#[tauri::command]
fn read_clipboard() -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", "Get-Clipboard -Raw"])
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| format!("Не удалось прочитать буфер обмена: {e}"))?;
        if !output.status.success() {
            return Err("Буфер обмена пуст".to_string());
        }
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if text.is_empty() {
            Err("Буфер обмена пуст".to_string())
        } else {
            Ok(text)
        }
    }
    #[cfg(not(windows))]
    {
        Err("Буфер обмена доступен только в Windows-клиенте".to_string())
    }
}

fn run_elevated_install(script: &Path, source_dir: &Path) -> Result<(), String> {
    let args = format!(
        "-NoProfile -ExecutionPolicy Bypass -File \"{}\" -SourceDir \"{}\"",
        script.display(),
        source_dir.display()
    );
    let escaped = args.replace('\'', "''");
    let ps = format!(
        "$p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '{}'; if ($null -eq $p) {{ exit 1 }}; exit $p.ExitCode",
        escaped
    );
    let mut command = std::process::Command::new("powershell.exe");
    command.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let output = command
        .output()
        .map_err(|e| format!("Не удалось запустить PowerShell: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            "операция отменена или завершилась с ошибкой".to_string()
        };
        Err(format!("Не удалось установить помощник: {detail}"))
    }
}

#[tauri::command]
async fn install_helper(app: tauri::AppHandle) -> Result<(), String> {
    let source_dir = find_bundle_dir(&app)?;
    let script = source_dir.join("install-helper.ps1");
    tauri::async_runtime::spawn_blocking(move || run_elevated_install(&script, &source_dir))
        .await
        .map_err(|e| e.to_string())?
}

fn show_main(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            helper_call,
            install_helper,
            hostname,
            app_version,
            read_clipboard
        ])
        .setup(|app| {
            let show_item = MenuItem::with_id(app, "show", "Открыть Allotrope", true, None::<&str>)?;
            let toggle_item = MenuItem::with_id(
                app,
                "toggle",
                "Подключить / Отключить",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &toggle_item, &quit_item])?;
            let mut builder = TrayIconBuilder::with_id("allotrope-tray")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("Allotrope")
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "show" => show_main(app),
                    "toggle" => {
                        show_main(app);
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.emit("tray-toggle", ());
                        }
                    }
                    "quit" => {
                        let app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let _ = pipe_request(serde_json::json!({ "cmd": "disconnect" })).await;
                            app.exit(0);
                        });
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon().cloned() {
                builder = builder.icon(icon);
            }
            builder.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Keep the VPN helper session alive in the tray; quit via tray.
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running Allotrope");
}
