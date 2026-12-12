#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::{
    error::Error,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use tauri::{
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
    webview::WebviewWindowBuilder,
    Manager, WebviewUrl, WindowEvent,
};
use tauri_plugin_autostart::ManagerExt as AutostartManagerExt;
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};


#[cfg(windows)]
struct ProcessLifetimeJob(
    windows_sys::Win32::Foundation::HANDLE
);

#[cfg(windows)]
impl ProcessLifetimeJob {
    fn install() -> std::io::Result<()> {
        use windows_sys::Win32::{
            System::{
                JobObjects::{
                    AssignProcessToJobObject,
                    CreateJobObjectW,
                    SetInformationJobObject,
                    JobObjectExtendedLimitInformation,
                    JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                },
                Threading::GetCurrentProcess,
            },
        };

        unsafe {
            let handle = CreateJobObjectW(
                std::ptr::null(),
                std::ptr::null(),
            );

            if handle.is_null() {
                return Err(std::io::Error::last_os_error());
            }

            let job = Self(handle);

            let mut limits:
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
                std::mem::zeroed();

            limits.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let configured = SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const _,
                std::mem::size_of_val(&limits) as u32,
            );

            if configured == 0 {
                return Err(std::io::Error::last_os_error());
            }

            if AssignProcessToJobObject(
                job.0,
                GetCurrentProcess(),
            ) == 0 {
                return Err(std::io::Error::last_os_error());
            }

            // The current process belongs to this job.
            // Closing its last handle would terminate the app.
            // Keep the non-inheritable handle until OS exit.
            std::mem::forget(job);

            Ok(())
        }
    }
}

#[cfg(windows)]
impl Drop for ProcessLifetimeJob {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

struct BackendProcess {
    child: Mutex<Option<Child>>,
    extracted_directory: PathBuf,
}


impl BackendProcess {
    fn shutdown(&self) {
        let mut state = match self.child.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };

        if let Some(mut child) = state.take() {
            match child.try_wait() {
                Ok(Some(_)) => {}
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        // The Job Object provides the final process-tree
        // termination guarantee when the desktop exits.
        if let Err(error) =
            fs::remove_dir_all(&self.extracted_directory)
        {
            if error.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "Backend runtime cleanup deferred: {error}"
                );
            }
        }
    }
}

impl Drop for BackendProcess {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn extract_backend(app: &tauri::App) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let extracted_directory = app
        .path()
        .app_cache_dir()?
        .join("runtime")
        .join(std::process::id().to_string());
    fs::create_dir_all(&extracted_directory)?;
    let backend_path = extracted_directory.join("packet-analyzer-api.exe");
    fs::write(
        &backend_path,
        include_bytes!("../binaries/packet-analyzer-api.exe"),
    )?;
    Ok((backend_path, extracted_directory))
}

fn free_loopback_port() -> Result<u16, Box<dyn Error>> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

fn forward_output<R: Read + Send + 'static>(reader: R, stream_name: &'static str) {
    thread::spawn(move || {
        for line in BufReader::new(reader).lines() {
            match line {
                Ok(line) => eprintln!("[backend:{stream_name}] {line}"),
                Err(error) => {
                    eprintln!("[backend:{stream_name}] output read failed: {error}");
                    break;
                }
            }
        }
    });
}

fn backend_is_healthy(port: u16) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_millis(300)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let request = format!("GET /health HTTP/1.0\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", port);
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }

    let mut response = [0_u8; 128];
    let Ok(bytes_read) = stream.read(&mut response) else {
        return false;
    };
    let response = String::from_utf8_lossy(&response[..bytes_read]);
    response.starts_with("HTTP/1.1 200") || response.starts_with("HTTP/1.0 200")
}

fn wait_for_backend(child: &mut Child, port: u16) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if backend_is_healthy(port) {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            return Err(format!("The API process exited before becoming ready ({status}).").into());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err("The API process did not become ready within 30 seconds.".into())
}

fn show_about(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if let Err(error) = window.show().and_then(|_| window.set_focus()) {
            eprintln!("Could not show the About window: {error}");
            return;
        }
        if let Err(error) = window.eval("document.querySelector('[data-app-about]')?.click();") {
            eprintln!("Could not open the About dialog: {error}");
        }
    }
}

fn show_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if let Some(icon) = app.default_window_icon() {
            if let Err(error) = window.set_icon(icon.clone()) {
                eprintln!("Could not restore window icon: {error}");
            }
        }

        if let Err(error) = window.show()
            .and_then(|_| window.unminimize())
            .and_then(|_| window.set_focus())
        {
            eprintln!("Could not show the main window: {error}");
        }
    }
}


fn tray_is_arabic() -> bool {
    let Some(root) = std::env::var_os("APPDATA") else {
        return false;
    };

    let path = PathBuf::from(root)
        .join("PacketAnalyzerWeb")
        .join("preferences.json");

    let Ok(metadata) = fs::metadata(&path) else {
        return false;
    };

    if metadata.len() > 65536 {
        return false;
    }

    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };

    let Ok(value) = serde_json::from_str::<serde_json::Value>(&content) else {
        return false;
    };

    value.get("language").and_then(|v| v.as_str()) == Some("ar")
}

fn tray_text(arabic: bool, english: &'static str, arabic_text: &'static str) -> &'static str {
    if arabic { arabic_text } else { english }
}

fn configure_tray(app: &mut tauri::App, start_with_windows: bool) -> Result<(), Box<dyn Error>> {
    let arabic = tray_is_arabic();
    let open_item = MenuItem::with_id(app, "open", tray_text(arabic, "Open PacketAnalyzer", "فتح PacketAnalyzer"), true, None::<&str>)?;
    let autostart_item = CheckMenuItem::with_id(
        app,
        "start-with-windows",
        tray_text(arabic, "Start with Windows", "التشغيل مع Windows"),
        true,
        start_with_windows,
        None::<&str>,
    )?;
    let about_item = MenuItem::with_id(app, "about", tray_text(arabic, "About", "حول البرنامج"), true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", tray_text(arabic, "Quit", "خروج"), true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[&open_item, &autostart_item, &about_item, &separator, &quit_item],
    )?;
    let autostart_state = AtomicBool::new(start_with_windows);
    let autostart_item_for_events = autostart_item.clone();

    let icon = app.default_window_icon().cloned().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "The application icon is not configured.",
        )
    })?;

    TrayIconBuilder::with_id("packet-analyzer-tray")
        .icon(icon)
        .tooltip("PacketAnalyzer")
        .menu(&menu)
        .on_menu_event(move |app, event| match event.id().as_ref() {
            "open" => show_window(app),
            "about" => show_about(app),
            "start-with-windows" => {
                let enabled = !autostart_state.load(Ordering::Relaxed);
                let result = if enabled {
                    app.autolaunch().enable()
                } else {
                    app.autolaunch().disable()
                };
                match result {
                    Ok(()) => {
                        autostart_state.store(enabled, Ordering::Relaxed);
                        if let Err(error) = autostart_item_for_events.set_checked(enabled) {
                            eprintln!("Could not update the tray startup option: {error}");
                        }
                    }
                    Err(error) => {
                        eprintln!("Could not update Windows startup registration: {error}");
                        if let Err(reset_error) =
                            autostart_item_for_events.set_checked(!enabled)
                        {
                            eprintln!("Could not restore the tray startup option: {reset_error}");
                        }
                        app.dialog()
                            .message(format!("{}: {error}", tray_text(tray_is_arabic(), "Could not update Start with Windows", "تعذر تحديث التشغيل التلقائي")))
                            .title("PacketAnalyzer")
                            .kind(MessageDialogKind::Error)
                            .show(|_| {});
                    }
                }
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .build(app)?;


    let tray_app = app.handle().clone();

    thread::spawn(move || {
        let mut previous = arabic;

        loop {
            thread::sleep(Duration::from_secs(1));

            let current = tray_is_arabic();
            if current == previous {
                continue;
            }

            let open = open_item.clone();
            let startup = autostart_item.clone();
            let about = about_item.clone();
            let quit = quit_item.clone();

            let result = tray_app.run_on_main_thread(move || {
                let results = [
                    open.set_text(tray_text(current, "Open PacketAnalyzer", "\u{0641}\u{062a}\u{062d} PacketAnalyzer")),
                    startup.set_text(tray_text(current, "Start with Windows", "\u{0627}\u{0644}\u{062a}\u{0634}\u{063a}\u{064a}\u{0644} \u{0645}\u{0639} Windows")),
                    about.set_text(tray_text(current, "About", "\u{062d}\u{0648}\u{0644} \u{0627}\u{0644}\u{0628}\u{0631}\u{0646}\u{0627}\u{0645}\u{062c}")),
                    quit.set_text(tray_text(current, "Quit", "\u{062e}\u{0631}\u{0648}\u{062c}")),
                ];

                for result in results {
                    if let Err(error) = result {
                        eprintln!("Tray language update failed: {error}");
                    }
                }
            });

            if result.is_err() {
                break;
            }

            previous = current;
        }
    });

    Ok(())
}

#[cfg(windows)]
fn configure_windows_identity() -> Result<(), Box<dyn Error>> {
    #[link(name = "shell32")]
    extern "system" {
        fn SetCurrentProcessExplicitAppUserModelID(
            app_id: *const u16
        ) -> i32;
    }

    let app_id: Vec<u16> = "com.packetanalyzer.desktop"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let result = unsafe {
        SetCurrentProcessExplicitAppUserModelID(app_id.as_ptr())
    };

    if result < 0 {
        return Err(format!(
            "Windows application identity failed: 0x{:08X}",
            result as u32
        ).into());
    }

    Ok(())
}

fn run() -> Result<(), Box<dyn Error>> {
    #[cfg(windows)]
    configure_windows_identity()?;

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(
            |app, args, _cwd| {
                if !args.iter().any(|arg| arg == "--autostart") {
                    show_window(app);
                }
            }
        ))
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .args(["--autostart"])
                .app_name("PacketAnalyzerWeb")
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            #[cfg(windows)]
            ProcessLifetimeJob::install()?;

            let port = free_loopback_port()?;
            let (binary, extracted_directory) = extract_backend(app)?;

            let mut command = Command::new(binary);
            command
                .args(["--host", "127.0.0.1", "--port"])
                .arg(port.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .env("PACKET_ANALYZER_DESKTOP", "1");
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                command.creation_flags(0x0800_0000);
            }

            let mut child = match command.spawn() {
                Ok(child) => child,
                Err(error) => {
                    let _ = fs::remove_dir_all(&extracted_directory);
                    return Err(error.into());
                }
            };
            if let Some(stdout) = child.stdout.take() {
                forward_output(stdout, "stdout");
            }
            if let Some(stderr) = child.stderr.take() {
                forward_output(stderr, "stderr");
            }
            if let Err(error) = wait_for_backend(&mut child, port) {
                let _ = child.kill();
                let _ = child.wait();
                if let Err(cleanup_error) = fs::remove_dir_all(&extracted_directory) {
                    eprintln!("Could not remove temporary backend files: {cleanup_error}");
                }
                return Err(error);
            }
            app.manage(BackendProcess {
                child: Mutex::new(Some(child)),
                extracted_directory,
            });

            let url = format!("http://127.0.0.1:{port}").parse()?;
            let window_icon = app.default_window_icon().cloned().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "Application icon missing")
            })?;
            let window = WebviewWindowBuilder::new(app, "main", WebviewUrl::External(url))
                .icon(window_icon.clone())?
                .title("PacketAnalyzer")
                .inner_size(1440.0, 960.0)
                .min_inner_size(880.0, 640.0)
                .center()
                .build()?;
            window.set_icon(window_icon)?;
            window.set_skip_taskbar(false)?;

            let event_window = window.clone();
            window.on_window_event(move |event| {
                let window = &event_window;
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    if let Err(error) = window.hide() {
                        eprintln!("Could not hide the main window: {error}");
                    }
                }
            });

            let start_with_windows = app.autolaunch().is_enabled()?;
            configure_tray(app, start_with_windows)?;
            if std::env::args_os().any(|argument| argument == "--autostart") {
                window.hide()?;
            }
            Ok(())
        })
        .build(tauri::generate_context!())?
        .run(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                if let Some(backend) =
                    app.try_state::<BackendProcess>()
                {
                    backend.shutdown();
                }
            }
        });
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("PacketAnalyzerWeb desktop startup failed: {error}");
        std::process::exit(1);
    }
}
