#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn shared_state_path() -> PathBuf {
  #[cfg(target_os = "windows")]
  let root = std::env::var("APPDATA")
    .map(PathBuf::from)
    .unwrap_or_else(|_| std::env::temp_dir());
  #[cfg(not(target_os = "windows"))]
  let root = std::env::var("HOME")
    .map(|h| PathBuf::from(h).join(".config"))
    .unwrap_or_else(|_| std::env::temp_dir());
  root.join("ThreatNexa").join("shared_state.json")
}

#[tauri::command]
fn save_shared_state(json: String) -> Result<(), String> {
  let path = shared_state_path();
  if let Some(parent) = path.parent() {
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
  }
  fs::write(path, json).map_err(|e| e.to_string())
}

#[tauri::command]
fn load_shared_state() -> Result<String, String> {
  let path = shared_state_path();
  if !path.exists() {
    return Ok(String::new());
  }
  fs::read_to_string(path).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_running_apps() -> Result<Vec<String>, String> {
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let out = std::process::Command::new("tasklist")
      .args(["/FO", "CSV", "/NH"])
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut set = BTreeSet::new();
    let skip = [
      "system idle process", "system", "registry", "smss.exe", "csrss.exe",
      "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "fontdrvhost.exe",
      "dwm.exe", "winlogon.exe", "explorer.exe", "taskhostw.exe", "sihost.exe",
      "ctfmon.exe", "conhost.exe", "tasklist.exe", "runtimebroker.exe",
      "searchhost.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
      "msedgewebview2.exe", "threatnexa_admin.exe", "threatnexa_level1.exe",
      "threatnexa_level2.exe", "threatnexa_level3.exe"
    ];
    for line in text.lines() {
      let trimmed = line.trim();
      if !trimmed.starts_with('"') { continue; }
      if let Some(end) = trimmed[1..].find('"') {
        let exe = trimmed[1..1 + end].trim();
        let lower = exe.to_lowercase();
        if lower.ends_with(".exe") && !skip.contains(&lower.as_str()) {
          set.insert(exe.to_string());
        }
      }
    }
    return Ok(set.into_iter().collect());
  }
  #[cfg(not(target_os = "windows"))]
  {
    Ok(vec![])
  }
}

#[tauri::command]
fn stop_running_app(process_name: String) -> Result<String, String> {
  let clean = process_name.trim().to_string();
  let lower = clean.to_lowercase();
  if !lower.ends_with(".exe")
    || clean.contains(' ')
    || clean.contains('&')
    || clean.contains('|')
    || lower.starts_with("threatnexa")
    || ["explorer.exe", "svchost.exe", "csrss.exe", "lsass.exe", "wininit.exe", "services.exe", "dwm.exe", "msedgewebview2.exe"].contains(&lower.as_str())
  {
    return Err("Protected or invalid process name".into());
  }
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let out = std::process::Command::new("taskkill")
      .args(["/F", "/IM", &clean])
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .map_err(|e| e.to_string())?;
    if out.status.success() {
      return Ok(format!("Stopped {}", clean));
    } else {
      let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
      return Ok(if err.is_empty() { format!("{} not running", clean) } else { err });
    }
  }
  #[cfg(not(target_os = "windows"))]
  {
    Ok("Unsupported OS".into())
  }
}


#[tauri::command]
fn send_real_email(
  to_email: String,
  subject: String,
  body: String,
  smtp_host: String,
  smtp_port: u16,
  smtp_user: String,
  smtp_pass: String,
) -> Result<String, String> {
  if smtp_user.trim().is_empty() || smtp_pass.trim().is_empty() {
    return Err("SMTP credentials not configured".into());
  }
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let ps_script = r#"
      $ErrorActionPreference = 'Stop'
      $msg = New-Object System.Net.Mail.MailMessage($env:TN_SMTP_USER, $env:TN_MAIL_TO, $env:TN_MAIL_SUBJ, $env:TN_MAIL_BODY)
      $smtp = New-Object System.Net.Mail.SmtpClient($env:TN_SMTP_HOST, [int]$env:TN_SMTP_PORT)
      $smtp.EnableSsl = $true
      $smtp.Credentials = New-Object System.Net.NetworkCredential($env:TN_SMTP_USER, $env:TN_SMTP_PASS)
      $smtp.Send($msg)
      Write-Output "SENT"
    "#;
    let out = std::process::Command::new("powershell.exe")
      .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_script])
      .env("TN_SMTP_HOST", smtp_host.trim())
      .env("TN_SMTP_PORT", smtp_port.to_string())
      .env("TN_SMTP_USER", smtp_user.trim())
      .env("TN_SMTP_PASS", smtp_pass.trim())
      .env("TN_MAIL_TO", to_email.trim())
      .env("TN_MAIL_SUBJ", &subject)
      .env("TN_MAIL_BODY", &body)
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .map_err(|e| e.to_string())?;
    if out.status.success() {
      return Ok("Email sent".into());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    return Err(if err.is_empty() { "SMTP send failed".into() } else { err });
  }
  #[cfg(not(target_os = "windows"))]
  {
    Err("Native SMTP send is supported on Windows desktop".into())
  }
}

#[tauri::command]
fn open_external(url: String) -> Result<(), String> {
  let lower = url.to_lowercase();
  if !(lower.starts_with("mailto:") || lower.starts_with("https://") || lower.starts_with("http://")) {
    return Err("Unsupported URL scheme".into());
  }
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    std::process::Command::new("powershell.exe")
      .args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        "Start-Process -FilePath $env:TN_OPEN_URL",
      ])
      .env("TN_OPEN_URL", &url)
      .creation_flags(CREATE_NO_WINDOW)
      .spawn()
      .map_err(|e| e.to_string())?;
  }
  #[cfg(target_os = "macos")]
  {
    std::process::Command::new("open")
      .arg(&url)
      .spawn()
      .map_err(|e| e.to_string())?;
  }
  #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
  {
    std::process::Command::new("xdg-open")
      .arg(&url)
      .spawn()
      .map_err(|e| e.to_string())?;
  }
  Ok(())
}


#[tauri::command]
fn get_app_version(app: tauri::AppHandle) -> String {
  app.package_info().version.to_string()
}

#[tauri::command]
fn check_for_app_update(app: tauri::AppHandle) -> Result<String, String> {
  let current = app.package_info().version.to_string();
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let ps = r#"
$ErrorActionPreference = 'Stop'
$headers = @{ 'User-Agent' = 'ThreatNexa-Updater' }
try {
  $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/bhargavreddy45/threatnexa-apps/releases/latest' -Headers $headers -TimeoutSec 8
  $assets = @($rel.assets | ForEach-Object { @{ name = $_.name; url = $_.browser_download_url } })
  @{ current = $env:TN_CUR_VER; tag = $rel.tag_name; htmlUrl = $rel.html_url; assets = $assets } | ConvertTo-Json -Depth 4 -Compress
} catch {
  @{ current = $env:TN_CUR_VER; tag = ('v' + $env:TN_CUR_VER); htmlUrl = 'https://github.com/bhargavreddy45/threatnexa-apps/releases'; assets = @() } | ConvertTo-Json -Depth 3 -Compress
}
"#;
    let out = std::process::Command::new("powershell.exe")
      .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
      .env("TN_CUR_VER", &current)
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .map_err(|e| e.to_string())?;
    if out.status.success() {
      return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
  }
  #[cfg(not(target_os = "windows"))]
  {
    Ok(format!("{{"current":"{}","tag":"v{}","assets":[]}}", current, current))
  }
}

#[tauri::command]
fn download_and_run_update(download_url: String, file_name: String) -> Result<String, String> {
  let lower = download_url.to_lowercase();
  if !lower.starts_with("https://github.com/bhargavreddy45/threatnexa-apps/") && !lower.starts_with("https://objects.githubusercontent.com/") {
    return Err("Untrusted update URL".into());
  }
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let safe_name: String = file_name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_').collect();
    let dest = std::env::temp_dir().join(if safe_name.is_empty() { "ThreatNexa-update-setup.exe".to_string() } else { safe_name });
    let ps = r#"
$ErrorActionPreference = 'Stop'
Invoke-WebRequest -Uri $env:TN_UPD_URL -OutFile $env:TN_UPD_DEST -UseBasicParsing -TimeoutSec 120
Start-Process -FilePath $env:TN_UPD_DEST
"#;
    let out = std::process::Command::new("powershell.exe")
      .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
      .env("TN_UPD_URL", &download_url)
      .env("TN_UPD_DEST", dest.to_string_lossy().as_ref())
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .map_err(|e| e.to_string())?;
    if out.status.success() {
      return Ok(dest.to_string_lossy().to_string());
    }
    return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
  }
  #[cfg(not(target_os = "windows"))]
  {
    Err("Direct installer launch is supported on Windows".into())
  }
}

fn main() {
  tauri::Builder::default()
    .invoke_handler(tauri::generate_handler![
      open_external,
      save_shared_state,
      load_shared_state,
      list_running_apps,
      stop_running_app,
      send_real_email,
      get_app_version,
      check_for_app_update,
      download_and_run_update
    ])
    .run(tauri::generate_context!())
    .expect("error while running tauri application");
}
