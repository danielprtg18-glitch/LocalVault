#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#[allow(dead_code)]
#[path = "../../src/main.rs"]
mod engine;

use std::{ffi::OsString, path::Path};
use zeroize::Zeroizing;

#[tauri::command]
async fn operate(action: String, vault: String, files: Vec<String>, destination: String, index: u32, password: String, confirmation: String) -> Result<Vec<(u64, String)>, String> {
    let password = Zeroizing::new(password);
    let confirmation = Zeroizing::new(confirmation);
    tauri::async_runtime::spawn_blocking(move || {
        if password.is_empty() { return Err("Password is required.".into()); }
        if action == "list" {
            return engine::list_entries(Path::new(&vault), password.as_bytes())
                .map(|entries| entries.into_iter().map(|(size, name)| (size, name.to_string())).collect())
                .map_err(|e| format!("{e:#}"));
        }
        let mut args: Vec<OsString> = vec![action.clone().into(), vault.into()];
        match action.as_str() {
            "create" => {
                if password.chars().count() < 12 || *password != *confirmation {
                    return Err("Use matching passwords of at least 12 characters.".into());
                }
                if files.is_empty() { return Err("Select at least one file.".into()); }
                args.extend(files.into_iter().map(OsString::from));
            }
            "verify" => {}
            "extract" => { args.push(index.to_string().into()); args.push(destination.into()); }
            "backup" | "restore" => args.push(destination.into()),
            _ => return Err("Unsupported operation.".into()),
        }
        engine::run(&args, |_| Ok(password)).map_err(|e| format!("{e:#}"))?;
        Ok(Vec::new())
    }).await.map_err(|e| e.to_string())?
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![operate])
        .run(tauri::generate_context!())
        .expect("desktop application failed");
}
