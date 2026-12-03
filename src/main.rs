//! CoolCloud SecureConnect.
//!
//! A small OpenVPN client for CoolCloud Enterprise. It enrolls a workstation
//! with the instance, stores the tunnel profile, protects the app with a PIN
//! and can start the tunnel when the user logs in.
//!
//! The server decides whether a request is inside the Enterprise network by
//! looking at the request's source address. This client never claims "connected"
//! to the browser; it simply keeps a real OpenVPN process alive.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use rand::RngCore;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "secureconnect",
    about = "CoolCloud SecureConnect — Enterprise tunnel client",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Enroll this computer and choose a PIN.
    Setup,
    /// Start the OpenVPN tunnel (blocks unless --daemon).
    Connect {
        #[arg(long)]
        quiet: bool,
        /// Start in the background and return immediately.
        #[arg(long)]
        daemon: bool,
    },
    /// Stop a tunnel started by this client.
    Disconnect,
    /// Show tunnel, address and policy state.
    Status,
    /// Install the per-user login item.
    InstallAutostart,
    /// Remove the per-user login item.
    RemoveAutostart,
    /// Print this computer's SecureConnect configuration (no secrets).
    Show,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Config {
    server: String,
    token: String,
    device_name: String,
    profile_path: String,
    pin_salt: String,
    pin_hash: String,
    require_pin: bool,
    auto_connect: bool,
}

#[derive(Deserialize)]
struct EnrollResponse {
    token: String,
    profile: String,
    #[serde(rename = "requirePin", default)]
    require_pin: bool,
    #[serde(rename = "autoConnect", default)]
    auto_connect: bool,
    #[serde(rename = "serverHost", default)]
    server_host: String,
}

#[derive(Deserialize, Debug)]
struct ServerStatus {
    ip: String,
    enforced: bool,
    required: bool,
    connected: bool,
    #[serde(rename = "serverHost", default)]
    server_host: String,
}

fn config_dir() -> Result<PathBuf> {
    let base = dirs::config_dir().context("This system has no user config directory")?;
    Ok(base.join("CoolCloud").join("SecureConnect"))
}

fn config_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("config.json"))
}

fn pid_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("tunnel.pid"))
}

fn log_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("secureconnect.log"))
}

fn load_config() -> Result<Config> {
    let path = config_path()?;
    let text = fs::read_to_string(&path)
        .with_context(|| format!("No SecureConnect setup found at {}", path.display()))?;
    let cfg: Config = serde_json::from_str(&text).context("The SecureConnect config is not valid JSON")?;
    Ok(cfg)
}

fn save_config(cfg: &Config) -> Result<()> {
    let dir = config_dir()?;
    fs::create_dir_all(&dir)?;
    let path = config_path()?;
    fs::write(&path, serde_json::to_string_pretty(cfg)?)?;
    restrict(&path)?;
    Ok(())
}

#[cfg(unix)]
fn restrict(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> Result<()> {
    /* Windows inherits the user's profile ACL; no extra mode bits. */
    Ok(())
}

fn hash_pin(salt: &str, pin: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(pin.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn new_salt() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{:02x}", byte)).collect()
}

fn validate_pin(pin: &str) -> Result<()> {
    if pin.chars().count() < 6 {
        bail!("Choose a PIN with at least 6 characters.");
    }
    if pin.chars().all(|c| c.is_ascii_digit()) && pin.len() < 6 {
        bail!("A 6-digit PIN is the minimum.");
    }
    Ok(())
}

fn ask(label: &str) -> Result<String> {
    print!("{}: ", label);
    io::stdout().flush()?;
    let mut value = String::new();
    io::stdin().read_line(&mut value)?;
    Ok(value.trim().to_string())
}

fn ask_default(label: &str, default: &str) -> Result<String> {
    let value = ask(&format!("{} [{}]", label, default))?;
    Ok(if value.is_empty() { default.to_string() } else { value })
}

/// Read a PIN. In a terminal this is a hidden prompt; for an autostart launch
/// it falls back to a native password dialog so the user is still asked.
fn read_pin(prompt: &str) -> Result<String> {
    if atty_stdin() {
        return rpassword::prompt_password(format!("{}: ", prompt)).context("Could not read the PIN");
    }
    if let Some(pin) = native_password_dialog(prompt) {
        return Ok(pin);
    }
    rpassword::prompt_password(format!("{}: ", prompt)).context("Could not read the PIN")
}

fn atty_stdin() -> bool {
    use std::io::IsTerminal;
    io::stdin().is_terminal()
}

fn native_password_dialog(prompt: &str) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        /* A small WinForms dialog keeps the PIN masked. The launcher has no
           console (autostart), so this is the only prompt the user sees. */
        let script = "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; $f=New-Object System.Windows.Forms.Form; $f.Text='CoolCloud SecureConnect'; $f.Size=New-Object System.Drawing.Size(380,170); $f.StartPosition='CenterScreen'; $f.TopMost=$true; $l=New-Object System.Windows.Forms.Label; $l.Text='Enter your SecureConnect PIN'; $l.SetBounds(16,14,340,20); $b=New-Object System.Windows.Forms.TextBox; $b.UseSystemPasswordChar=$true; $b.SetBounds(16,44,332,24); $ok=New-Object System.Windows.Forms.Button; $ok.Text='Unlock'; $ok.SetBounds(196,90,72,28); $ok.DialogResult=[System.Windows.Forms.DialogResult]::OK; $c=New-Object System.Windows.Forms.Button; $c.Text='Cancel'; $c.SetBounds(276,90,72,28); $c.DialogResult=[System.Windows.Forms.DialogResult]::Cancel; $f.Controls.AddRange(@($l,$b,$ok,$c)); $f.AcceptButton=$ok; $f.CancelButton=$c; $f.Add_Shown({$b.Focus()}); if($f.ShowDialog() -eq 'OK'){[Console]::Out.Write($b.Text)}";
        let output = ProcessCommand::new("powershell")
            .args(["-NoProfile", "-STA", "-WindowStyle", "Hidden", "-Command", script])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if value.is_empty() {
            None
        } else {
            Some(value)
        }
    }
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "display dialog \"{}\" default answer \"\" with hidden answer buttons {{\"Cancel\", \"Unlock\"}} default button \"Unlock\" with title \"CoolCloud SecureConnect\"",
            prompt.replace('"', "")
        );
        let output = ProcessCommand::new("osascript").args(["-e", &script]).output().ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        text.split("text returned:")
            .nth(1)
            .map(|part| part.trim().to_string())
            .filter(|value| !value.is_empty())
    }
    #[cfg(target_os = "linux")]
    {
        let output = ProcessCommand::new("zenity")
            .args(["--password", "--title", "CoolCloud SecureConnect"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if value.is_empty() {
            None
        } else {
            Some(value)
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = prompt;
        None
    }
}

fn client() -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(format!("CoolCloud-SecureConnect/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .context("Could not create an HTTP client")
}

fn setup(existing: Option<Config>) -> Result<()> {
    println!();
    println!("  CoolCloud SecureConnect setup");
    println!("  -----------------------------");
    println!("  The server gives this computer a tunnel profile and a device token.");
    println!();

    let default_server = existing
        .as_ref()
        .map(|cfg| cfg.server.clone())
        .unwrap_or_else(|| "https://cloud.example.com".to_string());
    let mut server = ask_default("CoolCloud server URL", &default_server)?;
    while server.ends_with('/') {
        server.pop();
    }
    if !(server.starts_with("https://") || server.starts_with("http://")) {
        bail!("Use a full URL, for example https://cloud.example.com");
    }
    println!();
    println!("  Sign in with your CoolCloud account.");
    println!("  Leave the username blank when your administrator gave you a one-time code only.");
    let username = ask("CoolCloud username or email (optional)")?;
    let password = if username.trim().is_empty() {
        String::new()
    } else {
        rpassword::prompt_password("CoolCloud password (hidden): ")
            .context("Could not read the CoolCloud password")?
    };
    let code = rpassword::prompt_password("Admin enrollment code (hidden): ")
        .context("Could not read the enrollment code")?;
    if code.trim().is_empty() {
        bail!("The enrollment code cannot be empty.");
    }
    let hostname = hostname();
    let device_name = ask_default("Device name", &hostname)?;
    let pin = rpassword::prompt_password("Choose a PIN (at least 6 characters): ")?;
    validate_pin(&pin)?;
    let confirm = rpassword::prompt_password("Repeat the PIN: ")?;
    if pin != confirm {
        bail!("The PINs do not match.");
    }

    println!();
    println!("  Enrolling with {}…", server);
    let response = client()?
        .post(format!("{}/api/secureconnect/enroll", server))
        .json(&serde_json::json!({
            "code": code.trim(),
            "name": device_name,
            "username": username.trim(),
            "password": password
        }))
        .send()
        .context("Could not reach the CoolCloud server")?;
    let status = response.status();
    let body = response.text().unwrap_or_default();
    if !status.is_success() {
        let message = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| value.get("error").and_then(|error| error.as_str()).map(String::from))
            .unwrap_or_else(|| format!("Enrollment failed ({})", status));
        bail!(message);
    }
    let enrolled: EnrollResponse = serde_json::from_str(&body).context("The server returned an unexpected enrollment response")?;
    if enrolled.profile.trim().is_empty() {
        bail!("The server sent an empty tunnel profile. Ask your administrator to finish SecureConnect settings.");
    }

    let dir = config_dir()?;
    fs::create_dir_all(&dir)?;
    let profile_path = dir.join("tunnel.ovpn");
    fs::write(&profile_path, enrolled.profile.trim_end())?;
    restrict(&profile_path)?;

    let salt = new_salt();
    let cfg = Config {
        server,
        token: enrolled.token,
        device_name: device_name.clone(),
        profile_path: profile_path.to_string_lossy().to_string(),
        pin_salt: salt.clone(),
        pin_hash: hash_pin(&salt, &pin),
        require_pin: enrolled.require_pin,
        auto_connect: enrolled.auto_connect,
    };
    save_config(&cfg)?;

    println!();
    println!("  Enrolled “{}” with {}.", device_name, enrolled.server_host);
    println!("  Tunnel profile: {}", profile_path.display());
    if cfg.auto_connect {
        match install_autostart() {
            Ok(()) => println!("  Autostart installed for this user."),
            Err(error) => println!("  Could not install autostart: {}", error),
        }
    }
    println!("  Run `secureconnect connect` to start the tunnel.");
    println!();
    Ok(())
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "Workstation".to_string())
}

fn find_openvpn() -> Result<PathBuf> {
    if let Ok(value) = std::env::var("SECURECONNECT_OPENVPN") {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Ok(path);
        }
    }
    #[cfg(target_os = "windows")]
    {
        for candidate in [
            r"C:\Program Files\OpenVPN\bin\openvpn.exe",
            r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe",
        ] {
            let path = PathBuf::from(candidate);
            if path.is_file() {
                return Ok(path);
            }
        }
    }
    let path = PathBuf::from("openvpn");
    let probe = ProcessCommand::new(&path).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status();
    if probe.map(|status| status.success()).unwrap_or(false) {
        return Ok(path);
    }
    bail!(
        "OpenVPN was not found. Install OpenVPN, then set SECURECONNECT_OPENVPN to the executable path."
    )
}

fn connect(quiet: bool, daemon: bool) -> Result<()> {
    let cfg = load_config()?;
    if daemon {
        return spawn_daemon();
    }
    if cfg.require_pin {
        let pin = read_pin("SecureConnect PIN")?;
        if hash_pin(&cfg.pin_salt, &pin) != cfg.pin_hash {
            bail!("That PIN is not correct.");
        }
    }
    if let Ok(pid) = read_pid() {
        if process_running(pid) {
            println!("SecureConnect is already running (pid {}).", pid);
            return Ok(());
        }
    }
    let openvpn = find_openvpn()?;
    let profile = PathBuf::from(&cfg.profile_path);
    if !profile.is_file() {
        bail!("Tunnel profile is missing at {}. Run `secureconnect setup` again.", profile.display());
    }

    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path()?)?;
    let log_err = log.try_clone()?;
    let mut command = ProcessCommand::new(&openvpn);
    command
        .arg("--config")
        .arg(&profile)
        .arg("--auth-nocache")
        .arg("--verb")
        .arg(if quiet { "1" } else { "3" })
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = command.spawn().with_context(|| format!("Could not start {}", openvpn.display()))?;
    let pid = child.id();
    fs::write(pid_path()?, pid.to_string())?;
    restrict(&pid_path()?)?;
    if !quiet {
        println!("Tunnel started (pid {}). SecureConnect is using {}.", pid, profile.display());
    }

    let alive = Arc::new(AtomicBool::new(true));
    let heartbeat = {
        let alive = Arc::clone(&alive);
        let cfg = cfg.clone();
        thread::spawn(move || heartbeat_loop(cfg, alive))
    };

    let status = child.wait();
    alive.store(false, Ordering::Relaxed);
    let _ = fs::remove_file(pid_path()?);
    let _ = heartbeat.join();
    let code = status?.code().unwrap_or(1);
    if code != 0 {
        bail!(
            "OpenVPN exited with status {}. See {} for the tunnel log.",
            code,
            log_path()?.display()
        );
    }
    Ok(())
}

fn heartbeat_loop(cfg: Config, alive: Arc<AtomicBool>) {
    let Ok(client) = client() else {
        return;
    };
    while alive.load(Ordering::Relaxed) {
        let _ = client
            .post(format!("{}/api/secureconnect/heartbeat", cfg.server))
            .bearer_auth(&cfg.token)
            .json(&serde_json::json!({ "name": cfg.device_name }))
            .send();
        for _ in 0..60 {
            if !alive.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_secs(1));
        }
    }
}

fn spawn_daemon() -> Result<()> {
    let exe = std::env::current_exe()?;
    let log = fs::OpenOptions::new().create(true).append(true).open(log_path()?)?;
    let log_err = log.try_clone()?;
    let mut command = ProcessCommand::new(exe);
    command
        .args(["connect", "--quiet"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        command.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let child = command.spawn().context("Could not start the background tunnel")?;
    println!("SecureConnect started in the background (pid {}).", child.id());
    Ok(())
}

fn read_pid() -> Result<u32> {
    let text = fs::read_to_string(pid_path()?)?;
    Ok(text.trim().parse().context("The tunnel pid file is damaged")?)
}

fn process_running(pid: u32) -> bool {
    #[cfg(target_os = "windows")]
    {
        let output = ProcessCommand::new("tasklist")
            .args(["/FI", &format!("PID eq {}", pid), "/NH"])
            .output();
        match output {
            Ok(result) => String::from_utf8_lossy(&result.stdout).contains(&pid.to_string()),
            Err(_) => false,
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        ProcessCommand::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
}

fn disconnect() -> Result<()> {
    let pid = read_pid().context("No tunnel pid file. Is SecureConnect running?")?;
    #[cfg(target_os = "windows")]
    {
        ProcessCommand::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .status()
            .context("Could not stop OpenVPN")?;
    }
    #[cfg(not(target_os = "windows"))]
    {
        ProcessCommand::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .context("Could not stop OpenVPN")?;
    }
    let _ = fs::remove_file(pid_path()?);
    println!("SecureConnect tunnel stopped.");
    Ok(())
}

fn status() -> Result<()> {
    let cfg = load_config()?;
    let running = read_pid().map(|pid| process_running(pid)).unwrap_or(false);
    let response = client()?
        .get(format!("{}/api/secureconnect/status", cfg.server))
        .send()
        .context("Could not reach the CoolCloud server")?;
    let state: ServerStatus = response.json().context("The server did not return a status")?;
    println!();
    println!("  SecureConnect");
    println!("  -------------");
    println!("  Device:        {}", cfg.device_name);
    println!("  Server:        {}", cfg.server);
    println!("  Tunnel:        {}", if running { "running" } else { "stopped" });
    println!("  Your address:  {}", state.ip);
    println!("  Enforcement:   {}", if state.enforced { "required" } else { "optional" });
    println!("  Allowed:       {}", if state.connected { "yes" } else { "no" });
    println!("  Policy host:   {}", state.server_host);
    if state.required {
        println!();
        println!("  This address is outside the Enterprise ranges. Run `secureconnect connect`.");
    }
    println!();
    Ok(())
}

fn show() -> Result<()> {
    let cfg = load_config()?;
    println!("device:   {}", cfg.device_name);
    println!("server:   {}", cfg.server);
    println!("profile:  {}", cfg.profile_path);
    println!("pin:      {}", if cfg.require_pin { "required" } else { "not required" });
    println!("autostart:{}", if cfg.auto_connect { "enabled" } else { "disabled" });
    println!("token:    stored (not printed)");
    Ok(())
}

/* ------------------------------- autostart -------------------------------- */

fn autostart_command() -> Result<String> {
    let exe = std::env::current_exe()?;
    Ok(format!("\"{}\" connect --daemon --quiet", exe.display()))
}

#[cfg(target_os = "windows")]
fn install_autostart() -> Result<()> {
    let status = ProcessCommand::new("reg")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "CoolCloudSecureConnect",
            "/t",
            "REG_SZ",
            "/d",
            &autostart_command()?,
            "/f",
        ])
        .status()
        .context("Could not update the Run key")?;
    if !status.success() {
        bail!("reg add failed");
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn remove_autostart() -> Result<()> {
    let _ = ProcessCommand::new("reg")
        .args([
            "delete",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "CoolCloudSecureConnect",
            "/f",
        ])
        .status();
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_autostart() -> Result<()> {
    let home = dirs::home_dir().context("No home directory")?;
    let dir = home.join("Library").join("LaunchAgents");
    fs::create_dir_all(&dir)?;
    let exe = std::env::current_exe()?;
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.coolcloud.secureconnect</string>
  <key>ProgramArguments</key><array>
    <string>{}</string><string>connect</string><string>--daemon</string><string>--quiet</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
</dict></plist>
"#,
        exe.display()
    );
    let path = dir.join("com.coolcloud.secureconnect.plist");
    fs::write(&path, plist)?;
    let _ = ProcessCommand::new("launchctl").args(["load", "-w", path.to_string_lossy().as_ref()]).status();
    Ok(())
}

#[cfg(target_os = "macos")]
fn remove_autostart() -> Result<()> {
    let home = dirs::home_dir().context("No home directory")?;
    let path = home
        .join("Library")
        .join("LaunchAgents")
        .join("com.coolcloud.secureconnect.plist");
    let _ = ProcessCommand::new("launchctl").args(["unload", "-w", path.to_string_lossy().as_ref()]).status();
    let _ = fs::remove_file(path);
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_autostart() -> Result<()> {
    let home = dirs::home_dir().context("No home directory")?;
    let dir = home.join(".config").join("systemd").join("user");
    fs::create_dir_all(&dir)?;
    let exe = std::env::current_exe()?;
    let unit = format!(
        "[Unit]\nDescription=CoolCloud SecureConnect tunnel\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart={} connect --daemon --quiet\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n",
        exe.display()
    );
    let path = dir.join("coolcloud-secureconnect.service");
    fs::write(&path, unit)?;
    let _ = ProcessCommand::new("systemctl")
        .args(["--user", "enable", "--now", "coolcloud-secureconnect.service"])
        .status();
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_autostart() -> Result<()> {
    let _ = ProcessCommand::new("systemctl")
        .args(["--user", "disable", "--now", "coolcloud-secureconnect.service"])
        .status();
    let home = dirs::home_dir().context("No home directory")?;
    let _ = fs::remove_file(
        home.join(".config")
            .join("systemd")
            .join("user")
            .join("coolcloud-secureconnect.service"),
    );
    Ok(())
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn install_autostart() -> Result<()> {
    bail!("Autostart is not implemented for this platform.")
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn remove_autostart() -> Result<()> {
    bail!("Autostart is not implemented for this platform.")
}

fn interactive() -> Result<()> {
    println!();
    println!("  CoolCloud SecureConnect");
    println!("  -----------------------");
    println!("  1) Set up this computer");
    println!("  2) Connect the tunnel");
    println!("  3) Status");
    println!("  4) Disconnect");
    println!("  5) Quit");
    let choice = ask("Choose")?;
    match choice.as_str() {
        "1" => setup(None),
        "2" => connect(false, false),
        "3" => status(),
        "4" => disconnect(),
        _ => Ok(()),
    }
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Command::Setup) => {
            let existing = load_config().ok();
            setup(existing)
        }
        Some(Command::Connect { quiet, daemon }) => connect(quiet, daemon),
        Some(Command::Disconnect) => disconnect(),
        Some(Command::Status) => status(),
        Some(Command::InstallAutostart) => install_autostart(),
        Some(Command::RemoveAutostart) => remove_autostart(),
        Some(Command::Show) => show(),
        None => interactive(),
    };
    if let Err(error) = result {
        eprintln!("\n  SecureConnect: {:#}\n", error);
        std::process::exit(1);
    }
}
