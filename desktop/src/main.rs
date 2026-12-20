#[tauri::command]
async fn manage(body: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        nipper::admin(&body).map_err(|_| "Request declined".to_owned())
    })
    .await
    .map_err(|_| "Unavailable".to_owned())?
}
#[tauri::command]
fn ready(window: tauri::WebviewWindow) {
    let _ = window.set_title("Nipper · Vault");
    println!("Nipper vault view ready");
}
fn main() {
    tauri::Builder::default()
        .setup(|app| {
            #[cfg(target_os = "macos")]
            {
                use tauri::{
                    Manager,
                    menu::{Menu, MenuItem},
                    tray::TrayIconBuilder,
                };
                let open = MenuItem::with_id(app, "show", "Show Nipper", true, None::<&str>)?;
                let quit = MenuItem::with_id(app, "exit", "Quit desktop", true, None::<&str>)?;
                let menu = Menu::with_items(app, &[&open, &quit])?;
                let tray = TrayIconBuilder::new()
                    .title("Nipper …")
                    .menu(&menu)
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => {
                            if let Some(window) = app.get_webview_window("main") {
                                let _ = window.show();
                                let _ = window.unminimize();
                                let _ = window.set_focus();
                            }
                        }
                        "exit" => app.exit(0),
                        _ => {}
                    })
                    .build(app)?;
                std::thread::spawn(move || {
                    let mut previous = "";
                    loop {
                        let title = if nipper::request("/instance", "{}", "").is_ok() {
                            "Nipper ●"
                        } else {
                            "Nipper ○"
                        };
                        if tray.set_title(Some(title)).is_err() {
                            break;
                        }
                        if title != previous {
                            println!(
                                "Menu {title}, positioned={}",
                                matches!(tray.rect(), Ok(Some(_)))
                            );
                            previous = title;
                        }
                        std::thread::sleep(std::time::Duration::from_secs(5));
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![manage, ready])
        .run(tauri::generate_context!())
        .expect("desktop unavailable");
}
