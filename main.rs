#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod logger;
mod safety;
mod shredder;
mod trim;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::{Emitter, Manager, State};

use crate::logger::SessionLogger;
use crate::shredder::{shred_path, ShredOptions};

#[derive(Default)]
struct AppState {
    logger: Mutex<Option<SessionLogger>>,
}

#[derive(Serialize, Clone)]
struct PassProgress {
    file: String,
    pass: u8,
    total_passes: u8,
    pass_label: &'static str,
    bytes_done: u64,
    bytes_total: u64,
}

#[derive(Serialize, Clone)]
struct FileResult {
    file: String,
    ok: bool,
    error: Option<String>,
}

#[derive(Deserialize)]
struct ShredRequest {
    paths: Vec<String>,
    ssd_trim: bool,
    scrub_metadata: bool,
}

#[tauri::command]
fn init_session(state: State<'_, AppState>) -> Result<String, String> {
    let logger = SessionLogger::new().map_err(|e| e.to_string())?;
    let id = logger.session_id().to_string();
    *state.logger.lock().unwrap() = Some(logger);
    Ok(id)
}

#[tauri::command]
async fn shred_files(
    req: ShredRequest,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<FileResult>, String> {
    let opts = ShredOptions {
        ssd_trim: req.ssd_trim,
        scrub_metadata: req.scrub_metadata,
    };

    let mut results = Vec::new();

    for raw in req.paths {
        let path = PathBuf::from(&raw);

        // Safety gate — never touch protected system directories
        if let Err(e) = safety::guard(&path) {
            let msg = format!("BLOCKED: {}", e);
            log_event(&state, "BLOCK", &raw, Some(&msg));
            results.push(FileResult {
                file: raw,
                ok: false,
                error: Some(msg),
            });
            continue;
        }

        log_event(&state, "START", &raw, None);

        let app_handle = app.clone();
        let file_for_cb = raw.clone();

        let outcome = shred_path(&path, &opts, move |p| {
            let _ = app_handle.emit(
                "shred://progress",
                PassProgress {
                    file: file_for_cb.clone(),
                    pass: p.pass,
                    total_passes: p.total_passes,
                    pass_label: p.label,
                    bytes_done: p.bytes_done,
                    bytes_total: p.bytes_total,
                },
            );
        });

        match outcome {
            Ok(()) => {
                log_event(&state, "SHREDDED", &raw, None);
                results.push(FileResult {
                    file: raw,
                    ok: true,
                    error: None,
                });
            }
            Err(e) => {
                let msg = e.to_string();
                log_event(&state, "ERROR", &raw, Some(&msg));
                results.push(FileResult {
                    file: raw,
                    ok: false,
                    error: Some(msg),
                });
            }
        }
    }

    Ok(results)
}

fn log_event(state: &State<'_, AppState>, kind: &str, path: &str, detail: Option<&str>) {
    if let Some(logger) = state.logger.lock().unwrap().as_mut() {
        let _ = logger.write(kind, path, detail);
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![init_session, shred_files])
        .setup(|app| {
            let _ = app.get_webview_window("main");
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Digital Shredder");
}
