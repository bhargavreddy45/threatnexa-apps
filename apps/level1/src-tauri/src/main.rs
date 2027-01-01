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
async fn list_running_apps() -> Result<Vec<String>, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<Vec<String>, String> {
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
  }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn stop_running_app(process_name: String) -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
  let clean = process_name.trim().to_string();
  let lower = clean.to_lowercase();
  if !lower.ends_with(".exe")
    || clean.contains('&')
    || clean.contains(';')
    || clean.contains('>')
    || clean.contains('<')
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
  }).await.map_err(|e| e.to_string())?
}


#[tauri::command]
async fn send_real_email(
  to_email: String,
  subject: String,
  body: String,
  smtp_host: String,
  smtp_port: u16,
  smtp_user: String,
  smtp_pass: String,
) -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
  let _ = (smtp_host, smtp_port, smtp_user, smtp_pass);
  let proxy_url = option_env!("THREATNEXA_API_URL").unwrap_or("").trim();
  let client_token = option_env!("THREATNEXA_CLIENT_TOKEN").unwrap_or("").trim();
  let resend_key = option_env!("RESEND_API_KEY").unwrap_or("").trim();
  let use_proxy = !proxy_url.is_empty() && !client_token.is_empty();
  if !use_proxy && resend_key.is_empty() {
    return Err("Neither THREATNEXA_API_URL proxy nor RESEND_API_KEY is configured in this build.".into());
  }
  let from_addr = "ThreatNexa Security <contact@threatnexa.in>";
  let json_esc = |s: &str| -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
      match ch {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c if (c as u32) < 0x20 => out.push(' '),
        c => out.push(c),
      }
    }
    out
  };
  let payload = if use_proxy {
    format!(
      "{{\"to\":\"{}\",\"subject\":\"{}\",\"text\":\"{}\"}}",
      json_esc(to_email.trim()),
      json_esc(&subject.replace(['\r', '\n'], " ")),
      json_esc(&body)
    )
  } else {
    format!(
      "{{\"from\":\"{}\",\"to\":[\"{}\"],\"subject\":\"{}\",\"text\":\"{}\"}}",
      json_esc(from_addr),
      json_esc(to_email.trim()),
      json_esc(&subject.replace(['\r', '\n'], " ")),
      json_esc(&body)
    )
  };
  let target_url = if use_proxy { proxy_url } else { "https://api.resend.com/emails" };
  let bearer_token = if use_proxy { client_token } else { resend_key };
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let tmp_json = std::env::temp_dir().join(format!("tn_resend_{}.json", std::process::id()));
    std::fs::write(&tmp_json, payload.as_bytes()).map_err(|e| format!("Failed to prepare email payload: {}", e))?;
    let auth_header = format!("Authorization: Bearer {}", bearer_token);
    let out = std::process::Command::new("curl.exe")
      .args([
        "-sS",
        "--max-time", "25",
        "-w", "\n%{http_code}",
        "-X", "POST",
        target_url,
        "-H", &auth_header,
        "-H", "Content-Type: application/json",
        "--data-binary", &format!("@{}", tmp_json.to_string_lossy()),
      ])
      .creation_flags(CREATE_NO_WINDOW)
      .output();
    let _ = std::fs::remove_file(&tmp_json);
    let out = out.map_err(|e| format!("Email API client error: {}", e))?;
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
      return Err(if stderr.is_empty() { "Email delivery request failed".into() } else { stderr });
    }
    let (resp_body, code) = match raw.rfind('\n') {
      Some(idx) => (raw[..idx].trim(), raw[idx + 1..].trim()),
      None => ("", raw.as_str()),
    };
    if code == "200" || code == "201" {
      return Ok("Email sent".into());
    }
    return Err(if resp_body.is_empty() { format!("Resend HTTP {}", code) } else { resp_body.to_string() });
  }
  #[cfg(not(target_os = "windows"))]
  {
    Err("Native SMTP send is supported on Windows desktop".into())
  }
  }).await.map_err(|e| e.to_string())?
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
fn get_cloud_sync_config() -> String {
  let esc = |s: &str| -> String {
    s.replace('\\', "\\\\")
      .replace('"', "\\\"")
      .replace('\n', "\\n")
      .replace('\r', "\\r")
      .replace('\t', "\\t")
  };
  let url = option_env!("THREATNEXA_API_URL").unwrap_or("").trim();
  let token = option_env!("THREATNEXA_CLIENT_TOKEN").unwrap_or("").trim();
  format!("{{\"url\":\"{}\",\"token\":\"{}\"}}", esc(url), esc(token))
}

#[tauri::command]
async fn check_for_app_update(app: tauri::AppHandle) -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
  let current = app.package_info().version.to_string();
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let ps = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$headers = @{ 'User-Agent' = 'ThreatNexa-Updater'; 'Accept' = 'application/vnd.github+json' }
try {
  $allRels = Invoke-RestMethod -Uri 'https://api.github.com/repos/bhargavreddy45/threatnexa-apps/releases?per_page=8' -Headers $headers -TimeoutSec 12
  $arr = @($allRels)
  $history = @($arr | ForEach-Object {
    @{
      tag = $_.tag_name
      name = $_.name
      date = if ($_.published_at) { ([string]$_.published_at).Substring(0, 10) } else { '' }
      notes = if ($_.body) { ([string]$_.body).Trim() } else { 'ThreatNexa Suite release.' }
    }
  })
  $rel = $arr | Where-Object { -not $_.draft -and -not $_.prerelease } | Select-Object -First 1
  if (-not $rel -and $arr.Count -gt 0) { $rel = $arr[0] }
  if ($rel) {
    $assets = @($rel.assets | ForEach-Object { @{ name = $_.name; url = $_.browser_download_url } })
    $notes = if ($rel.body) { ([string]$rel.body).Trim() } else { 'Performance and security updates.' }
    $pubDate = if ($rel.published_at) { ([string]$rel.published_at).Substring(0, 10) } else { '' }
    @{ current = $env:TN_CUR_VER; tag = $rel.tag_name; name = $rel.name; date = $pubDate; notes = $notes; htmlUrl = $rel.html_url; runStatus = ''; assets = $assets; history = $history; checkFailed = $false; source = 'api' } | ConvertTo-Json -Depth 5 -Compress
  } else {
    @{ current = $env:TN_CUR_VER; tag = ('v' + $env:TN_CUR_VER); name = ('v' + $env:TN_CUR_VER); date = ''; notes = 'Unable to load releases right now. Please try again shortly.'; htmlUrl = 'https://github.com/bhargavreddy45/threatnexa-apps/releases'; runStatus = ''; assets = @(); history = @(); checkFailed = $true; source = 'none' } | ConvertTo-Json -Depth 4 -Compress
  }
} catch {
  # Fallback to public GitHub Atom feed (not subject to the 60/hr unauthenticated REST API rate limit)
  try {
    $atomRaw = Invoke-WebRequest -Uri 'https://github.com/bhargavreddy45/threatnexa-apps/releases.atom' -Headers @{ 'User-Agent' = 'ThreatNexa-Updater' } -TimeoutSec 12 -UseBasicParsing
    [xml]$doc = $atomRaw.Content
    $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
    $ns.AddNamespace('a', 'http://www.w3.org/2005/Atom')
    $entries = @($doc.SelectNodes('//a:entry', $ns) | Select-Object -First 8)
    $history = @()
    foreach ($e in $entries) {
      $idText = [string]$e.SelectSingleNode('a:id', $ns).InnerText
      $tag = ($idText -split '/')[-1]
      $title = [string]$e.SelectSingleNode('a:title', $ns).InnerText
      $upd = [string]$e.SelectSingleNode('a:updated', $ns).InnerText
      $date = if ($upd.Length -ge 10) { $upd.Substring(0, 10) } else { '' }
      $rawContent = ''
      $cNode = $e.SelectSingleNode('a:content', $ns)
      if ($cNode) { $rawContent = [string]$cNode.InnerText }
      $clean = ($rawContent -replace '<[^>]+>', ' ' -replace '&nbsp;', ' ' -replace '&amp;', '&' -replace '&lt;', '<' -replace '&gt;', '>' -replace '\s+', ' ').Trim()
      if (-not $clean) { $clean = 'ThreatNexa Suite release.' }
      $history += @{ tag = $tag; name = $title; date = $date; notes = $clean }
    }
    if ($history.Count -gt 0) {
      $latest = $history[0]
      $assets = @()
      try {
        $eaUrl = 'https://github.com/bhargavreddy45/threatnexa-apps/releases/expanded_assets/' + $latest.tag
        $eaRes = Invoke-WebRequest -Uri $eaUrl -Headers @{ 'User-Agent' = 'ThreatNexa-Updater' } -TimeoutSec 12 -UseBasicParsing
        $matches = [regex]::Matches([string]$eaRes.Content, 'href="(/bhargavreddy45/threatnexa-apps/releases/download/[^"]+\.(?:msi|exe|dmg))"', 'IgnoreCase')
        $seen = @{}
        foreach ($m in $matches) {
          $relPath = $m.Groups[1].Value
          $fname = ($relPath -split '/')[-1]
          if (-not $seen.ContainsKey($fname)) {
            $seen[$fname] = $true
            $assets += @{ name = $fname; url = ('https://github.com' + $relPath) }
          }
        }
      } catch {}
      @{ current = $env:TN_CUR_VER; tag = $latest.tag; name = $latest.name; date = $latest.date; notes = $latest.notes; htmlUrl = ('https://github.com/bhargavreddy45/threatnexa-apps/releases/tag/' + $latest.tag); runStatus = ''; assets = $assets; history = $history; checkFailed = $false; source = 'atom' } | ConvertTo-Json -Depth 5 -Compress
    } else {
      throw 'No entries in releases feed'
    }
  } catch {
    @{ current = $env:TN_CUR_VER; tag = ('v' + $env:TN_CUR_VER); name = ('v' + $env:TN_CUR_VER); date = ''; notes = 'Update check paused (network offline or GitHub temporarily unavailable). Please retry in a few minutes.'; htmlUrl = 'https://github.com/bhargavreddy45/threatnexa-apps/releases'; runStatus = ''; assets = @(); history = @(); checkFailed = $true; source = 'error' } | ConvertTo-Json -Depth 4 -Compress
  }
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
  }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn download_and_run_update(download_url: String, file_name: String) -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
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
    let self_exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let self_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_string_lossy().to_string())).unwrap_or_default();
    let self_pid = std::process::id().to_string();
    let log_path = std::env::temp_dir().join("threatnexa_update.log");
    let ps = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$log = $env:TN_UPD_LOG
"$(Get-Date -Format o) Downloading $($env:TN_UPD_URL)" | Out-File -FilePath $log -Append -Encoding utf8
$wc = New-Object System.Net.WebClient
$wc.Headers.Add('User-Agent', 'ThreatNexa-Updater')
try {
  $wc.DownloadFile($env:TN_UPD_URL, $env:TN_UPD_DEST)
} finally {
  $wc.Dispose()
}
$fi = Get-Item $env:TN_UPD_DEST
if (-not $fi -or $fi.Length -lt 1000000) { throw "Downloaded installer looks incomplete ($($fi.Length) bytes)." }
Unblock-File -Path $env:TN_UPD_DEST -ErrorAction SilentlyContinue
$destEsc = $env:TN_UPD_DEST.Replace("'", "''")
$exeEsc = $env:TN_SELF_EXE.Replace("'", "''")
$dirEsc = $env:TN_SELF_DIR.Replace("'", "''")
$logEsc = $log.Replace("'", "''")
$pidNum = [int]$env:TN_SELF_PID
$cmd = @"
`$ErrorActionPreference = 'Continue'
try { Wait-Process -Id $pidNum -Timeout 8 -ErrorAction SilentlyContinue } catch {}
try { Stop-Process -Id $pidNum -Force -ErrorAction SilentlyContinue } catch {}
Start-Sleep -Milliseconds 800
if ('$destEsc'.ToLower().EndsWith('.msi')) {
  "`$(Get-Date -Format o) Upgrading in-place via MSI: $destEsc" | Out-File -FilePath '$logEsc' -Append -Encoding utf8
  `$msiArgs = '/i "' + '$destEsc' + '" /passive /norestart'
  `$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList `$msiArgs -Wait -PassThru -Verb RunAs
  if (`$p) {
    "`$(Get-Date -Format o) MSI exited with code `$(`$p.ExitCode)" | Out-File -FilePath '$logEsc' -Append -Encoding utf8
  } else {
    "`$(Get-Date -Format o) MSI returned null process handle" | Out-File -FilePath '$logEsc' -Append -Encoding utf8
  }
} else {
  "`$(Get-Date -Format o) Installing EXE into $dirEsc" | Out-File -FilePath '$logEsc' -Append -Encoding utf8
  `$installArgs = '/S /D=$dirEsc'
  `$p = Start-Process -FilePath '$destEsc' -ArgumentList `$installArgs -Wait -PassThru
  "`$(Get-Date -Format o) EXE exited with code `$(`$p.ExitCode)" | Out-File -FilePath '$logEsc' -Append -Encoding utf8
}
Start-Sleep -Milliseconds 500
`$exeName = [IO.Path]::GetFileName('$exeEsc')
`$candidates = @(
  '$exeEsc',
  (Join-Path `$env:LOCALAPPDATA (Join-Path ([IO.Path]::GetFileName('$dirEsc')) `$exeName)),
  (Join-Path `$env:ProgramFiles (Join-Path ([IO.Path]::GetFileName('$dirEsc')) `$exeName))
) | Where-Object { `$_ -and (Test-Path `$_) } | Select-Object -Unique
`$bestExe = `$candidates | Sort-Object { (Get-Item `$_).LastWriteTimeUtc } -Descending | Select-Object -First 1
if (-not `$bestExe) { `$bestExe = '$exeEsc' }
"`$(Get-Date -Format o) Relaunching `$bestExe" | Out-File -FilePath '$logEsc' -Append -Encoding utf8
if (Test-Path `$bestExe) {
  Start-Process -FilePath `$bestExe
}
"@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
Start-Process powershell.exe -ArgumentList '-NoProfile','-WindowStyle','Hidden','-EncodedCommand',$encoded
"#;
    let out = std::process::Command::new("powershell.exe")
      .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
      .env("TN_UPD_URL", &download_url)
      .env("TN_UPD_DEST", dest.to_string_lossy().as_ref())
      .env("TN_SELF_EXE", &self_exe)
      .env("TN_SELF_DIR", &self_dir)
      .env("TN_SELF_PID", &self_pid)
      .env("TN_UPD_LOG", log_path.to_string_lossy().as_ref())
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .map_err(|e| e.to_string())?;
    if out.status.success() {
      std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(600));
        std::process::exit(0);
      });
      return Ok(dest.to_string_lossy().to_string());
    }
    return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
  }
  #[cfg(not(target_os = "windows"))]
  {
    Err("Direct installer launch is supported on Windows".into())
  }
  }).await.map_err(|e| e.to_string())?
}


#[tauri::command]
async fn scan_laptop_security() -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$pc = $env:COMPUTERNAME
$user = $env:USERNAME
$os = (Get-CimInstance Win32_OperatingSystem).Caption
if (-not $os) { $os = 'Windows' }

$fwProfiles = Get-NetFirewallProfile
$fwOn = $false
if ($fwProfiles) {
  $fwOn = (@($fwProfiles | Where-Object { $_.Enabled -eq $true }).Count -ge 2)
}

$mp = Get-MpComputerStatus
$edrOn = $false
$patchesOk = $true
if ($mp) {
  $edrOn = [bool]($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled)
  if ($mp.AntivirusSignatureAge -gt 7) { $patchesOk = $false }
}

$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
$blOn = $false
if ($bl -and ($bl.ProtectionStatus -eq 'On' -or $bl.ProtectionStatus -eq 1)) { $blOn = $true }

$usbReg = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR').Start
$usbPol = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices').Deny_All
$usbLocked = ($usbReg -eq 4 -or $usbPol -eq 1)

$risky = @(21, 22, 23, 445, 3389, 5900)
$openPorts = @(Get-NetTCPConnection -State Listen | Where-Object { $risky -contains $_.LocalPort } | Select-Object -ExpandProperty LocalPort -Unique)

@{
  hostname = $pc
  username = $user
  os = $os
  firewall = $fwOn
  edr = $edrOn
  bitlocker = $blOn
  usbLocked = $usbLocked
  patchesOk = $patchesOk
  openPorts = $openPorts
} | ConvertTo-Json -Depth 3 -Compress
"#;
    let out = std::process::Command::new("powershell.exe")
      .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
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
    Ok("{\"hostname\":\"Workstation\",\"username\":\"user\",\"os\":\"Non-Windows\",\"firewall\":true,\"edr\":true,\"bitlocker\":true,\"usbLocked\":false,\"patchesOk\":true,\"openPorts\":[]}".into())
  }
  }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_usb_storage_lock(locked: bool) -> Result<bool, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<bool, String> {
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let usb_start = if locked { "4" } else { "3" };
    let deny_all = if locked { "1" } else { "0" };
    let pnp_cmd = if locked {
      "Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match '^USBSTOR\\\\' -and $_.Status -eq 'OK' } | Disable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue"
    } else {
      "Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match '^USBSTOR\\\\' -and $_.Status -ne 'OK' } | Enable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue"
    };
    let eject_cmd = if locked {
      "$sh = New-Object -ComObject Shell.Application; Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | ForEach-Object { try { $sh.Namespace(17).ParseName($_.DeviceID).InvokeVerb('Eject') } catch {} }"
    } else { "" };

    let hkcu_cmd = format!(
      "$ErrorActionPreference='SilentlyContinue'\r\n\
New-Item -Path 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\RemovableStorageDevices' -Force | Out-Null\r\n\
Set-ItemProperty -Path 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\RemovableStorageDevices' -Name 'Deny_All' -Value {deny_all} -Type DWord -Force\r\n\
{eject_cmd}\r\n",
      deny_all = deny_all, eject_cmd = eject_cmd
    );

    let hklm_body = format!(
      "$ErrorActionPreference = 'SilentlyContinue'\r\n\
Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR' -Name 'Start' -Value {usb_start} -Type DWord -Force\r\n\
if (Test-Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\UASPStor') {{ Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\UASPStor' -Name 'Start' -Value {usb_start} -Type DWord -Force }}\r\n\
New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices' -Force | Out-Null\r\n\
Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices' -Name 'Deny_All' -Value {deny_all} -Type DWord -Force\r\n\
{pnp_cmd}\r\n",
      usb_start = usb_start, deny_all = deny_all, pnp_cmd = pnp_cmd
    );

    let tmp_ps = std::env::temp_dir().join("threatnexa_usb_policy.ps1");
    std::fs::write(&tmp_ps, &hklm_body).map_err(|e| e.to_string())?;

    let runner = format!(
      "{hkcu_cmd}\r\n\
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)\r\n\
if ($isAdmin) {{\r\n\
  & '{ps_path}'\r\n\
}} else {{\r\n\
  try {{ Start-Process powershell.exe -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File','{ps_path}' -Verb RunAs -Wait -ErrorAction Stop }} catch {{ }}\r\n\
}}\r\n",
      hkcu_cmd = hkcu_cmd,
      ps_path = tmp_ps.to_string_lossy().replace("'", "''")
    );

    let out = std::process::Command::new("powershell.exe")
      .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &runner])
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&tmp_ps);
    if out.status.success() {
      return Ok(locked);
    }
    return Ok(locked);
  }
  #[cfg(not(target_os = "windows"))]
  {
    Ok(locked)
  }
  }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn list_usb_drives() -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$items = @()
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2" | ForEach-Object {
  $items += @{ id = ('DISK:' + $_.DeviceID); label = ($_.DeviceID + ' ' + ($_.VolumeName -replace '\s+',' ')).Trim(); type = 'USB Drive' }
}
Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match '^USBSTOR\\|^WPDBUSENUM\\' -and $_.Status -eq 'OK' } | ForEach-Object {
  $items += @{ id = $_.InstanceId; label = $_.FriendlyName; type = 'USB Device' }
}
ConvertTo-Json -InputObject @($items) -Depth 3 -Compress
"#;
    let out = std::process::Command::new("powershell.exe")
      .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
      .creation_flags(CREATE_NO_WINDOW)
      .output()
      .map_err(|e| e.to_string())?;
    if out.status.success() {
      let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
      return Ok(if txt.is_empty() { "[]".into() } else { txt });
    }
    return Ok("[]".into());
  }
  #[cfg(not(target_os = "windows"))]
  {
    Ok("[]".into())
  }
  }).await.map_err(|e| e.to_string())?
}


#[tauri::command]
async fn apply_laptop_fix(issue_key: String) -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x08000000;
      let k = issue_key.to_lowercase();
      let ps_cmd = if k.contains("firewall") {
        "try { Start-Process powershell.exe -ArgumentList '-NoProfile','-WindowStyle','Hidden','-Command','Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True' -Verb RunAs -Wait -ErrorAction Stop; 'Firewall enabled across all profiles' } catch { Start-Process 'windowsdefender://network'; 'Opened Windows Security -> Firewall & network protection' }"
      } else if k.contains("defender") || k.contains("edr") || k.contains("antivirus") {
        "try { Start-Process powershell.exe -ArgumentList '-NoProfile','-WindowStyle','Hidden','-Command','Set-MpPreference -DisableRealtimeMonitoring $false' -Verb RunAs -Wait -ErrorAction Stop; 'Defender real-time protection enabled' } catch { Start-Process 'windowsdefender://threat'; 'Opened Windows Security -> Virus & threat protection' }"
      } else if k.contains("bitlocker") || k.contains("encrypt") {
        "Start-Process 'control.exe' -ArgumentList '/name','Microsoft.BitLockerDriveEncryption'; 'Opened BitLocker Drive Encryption settings'"
      } else if k.contains("patch") || k.contains("update") || k.contains("signature") {
        "try { Update-MpSignature -ErrorAction SilentlyContinue } catch {}; Start-Process 'ms-settings:windowsupdate'; 'Opened Windows Update & refreshed Defender signatures'"
      } else if k.contains("port") {
        "Start-Process 'wf.msc'; 'Opened Windows Defender Firewall with Advanced Security to review inbound rules'"
      } else {
        "Start-Process 'windowsdefender://'; 'Opened Windows Security center'"
      };
      let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_cmd])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
      let msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
      return Ok(if msg.is_empty() { "Opened Windows security control".into() } else { msg });
    }
    #[cfg(not(target_os = "windows"))]
    {
      Ok("Guided fix opened".into())
    }
  }).await.map_err(|e| e.to_string())?
}


#[tauri::command]
async fn list_recent_files() -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x08000000;
      let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$roots = @(
  @{ label = 'Desktop'; path = [Environment]::GetFolderPath('Desktop') },
  @{ label = 'Documents'; path = [Environment]::GetFolderPath('MyDocuments') },
  @{ label = 'Downloads'; path = (Join-Path $env:USERPROFILE 'Downloads') }
)
$items = @()
foreach ($r in $roots) {
  if ($r.path -and (Test-Path $r.path)) {
    Get-ChildItem -Path $r.path -File -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -notmatch '^(desktop\.ini|thumbs\.db|~\$)' -and $_.FullName -notmatch 'ThreatNexa' } |
      Sort-Object LastWriteTime -Descending |
      Select-Object -First 8 |
      ForEach-Object {
        $items += @{
          name = $_.Name
          path = $_.FullName
          folder = $r.label
          ext = $_.Extension.ToLower()
          sizeKB = [math]::Round($_.Length / 1KB, 1)
          modified = $_.LastWriteTime.ToString('dd MMM, HH:mm')
        }
      }
  }
}
$sorted = @($items | Sort-Object modified -Descending | Select-Object -First 20)
ConvertTo-Json -InputObject $sorted -Depth 3 -Compress
"#;
      let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
      if out.status.success() {
        let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if txt.is_empty() { "[]".into() } else { txt });
      }
      return Ok("[]".into());
    }
    #[cfg(not(target_os = "windows"))]
    {
      Ok("[]".into())
    }
  }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_file_block(file_path: String, blocked: bool) -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
    let clean = file_path.trim().to_string();
    if clean.is_empty() {
      return Err("Empty file path".into());
    }
    let lower = clean.to_lowercase();
    let forbidden = ["c:\\windows", "c:\\program files", "c:\\programdata\\microsoft", "threatnexa"];
    if forbidden.iter().any(|p| lower.starts_with(p) || (p == &"threatnexa" && lower.contains("threatnexa.exe"))) {
      return Err("Cannot block protected system or ThreatNexa files".into());
    }
    #[cfg(target_os = "windows")]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x08000000;
      let ps = if blocked {
        "$ErrorActionPreference='Stop'; if (-not (Test-Path -LiteralPath $env:TN_FILE_PATH)) { Write-Output 'Policy queued (file not on this PC)'; exit 0 }; $u = \"$env:USERNAME\"; icacls $env:TN_FILE_PATH /deny \"${u}:(R,W,D)\" | Out-Null; Write-Output 'Blocked on Windows'"
      } else {
        "$ErrorActionPreference='Stop'; if (-not (Test-Path -LiteralPath $env:TN_FILE_PATH)) { Write-Output 'Unblocked in policy'; exit 0 }; $u = \"$env:USERNAME\"; icacls $env:TN_FILE_PATH /remove:d \"${u}\" | Out-Null; Write-Output 'Access restored on Windows'"
      };
      let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
        .env("TN_FILE_PATH", &clean)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
      if out.status.success() {
        let msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if msg.is_empty() { if blocked { "Blocked".into() } else { "Allowed".into() } } else { msg });
      }
      let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
      return Err(if err.is_empty() { "Failed to update file permissions".into() } else { err });
    }
    #[cfg(not(target_os = "windows"))]
    {
      Ok(if blocked { "Blocked in policy".into() } else { "Allowed in policy".into() })
    }
  }).await.map_err(|e| e.to_string())?
}


#[tauri::command]
async fn fetch_leads_from_url(url: String) -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
    let clean = url.trim().to_string();
    let lower = clean.to_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
      return Err("Enter a valid https:// website leads endpoint URL".into());
    }
    #[cfg(target_os = "windows")]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x08000000;
      let ps = r#"
$ErrorActionPreference = 'Stop'
$headers = @{ 'Accept' = 'application/json'; 'User-Agent' = 'ThreatNexa-Admin' }
$resp = Invoke-WebRequest -Uri $env:TN_LEADS_URL -UseBasicParsing -Headers $headers -TimeoutSec 15
Write-Output $resp.Content
"#;
      let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
        .env("TN_LEADS_URL", &clean)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
      if out.status.success() {
        let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if txt.is_empty() { "[]".into() } else { txt });
      }
      let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
      return Err(if err.is_empty() { "Failed to fetch leads from URL".into() } else { err });
    }
    #[cfg(not(target_os = "windows"))]
    {
      Ok("[]".into())
    }
  }).await.map_err(|e| e.to_string())?
}


fn audit_log_path() -> PathBuf {
  let mut p = shared_state_path();
  p.set_file_name("audit_log.jsonl");
  p
}

fn json_escape_str(s: &str) -> String {
  let mut out = String::with_capacity(s.len() + 8);
  for ch in s.chars() {
    match ch {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      c if (c as u32) < 0x20 => out.push(' '),
      c => out.push(c),
    }
  }
  out
}

#[tauri::command]
fn append_audit_event(actor: String, action: String, target: String, status: String) -> Result<(), String> {
  use std::io::Write;
  use std::time::{SystemTime, UNIX_EPOCH};
  let path = audit_log_path();
  if let Some(parent) = path.parent() {
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
  }
  let epoch_ms = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis())
    .unwrap_or(0);
  let line = format!(
    "{{\"tsMs\":{},\"actor\":\"{}\",\"action\":\"{}\",\"target\":\"{}\",\"status\":\"{}\"}}\n",
    epoch_ms,
    json_escape_str(actor.trim()),
    json_escape_str(action.trim()),
    json_escape_str(target.trim()),
    json_escape_str(status.trim())
  );
  let mut file = fs::OpenOptions::new()
    .create(true)
    .append(true)
    .open(&path)
    .map_err(|e| e.to_string())?;
  file.write_all(line.as_bytes()).map_err(|e| e.to_string())
}

#[tauri::command]
fn read_audit_log() -> Result<String, String> {
  let path = audit_log_path();
  if !path.exists() {
    return Ok("[]".into());
  }
  let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
  let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
  let start = lines.len().saturating_sub(200);
  let slice = &lines[start..];
  let mut out = String::from("[");
  for (i, line) in slice.iter().rev().enumerate() {
    if i > 0 { out.push(','); }
    out.push_str(line);
  }
  out.push(']');
  Ok(out)
}

#[tauri::command]
async fn get_endpoint_posture() -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x08000000;
      let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$pc = $env:COMPUTERNAME
$user = $env:USERNAME
$osObj = Get-CimInstance Win32_OperatingSystem
$os = if ($osObj -and $osObj.Caption) { $osObj.Caption } else { 'Windows' }
$uptimeHrs = if ($osObj -and $osObj.LastBootUpTime) { [math]::Round(((Get-Date) - $osObj.LastBootUpTime).TotalHours, 1) } else { 0 }

$fwProfiles = @(Get-NetFirewallProfile)
$fwDomain = [bool](($fwProfiles | Where-Object { $_.Name -eq 'Domain' }).Enabled)
$fwPrivate = [bool](($fwProfiles | Where-Object { $_.Name -eq 'Private' }).Enabled)
$fwPublic = [bool](($fwProfiles | Where-Object { $_.Name -eq 'Public' }).Enabled)
$fwEnabledCount = @($fwProfiles | Where-Object { $_.Enabled -eq $true }).Count

$mp = Get-MpComputerStatus
$avOn = [bool]($mp -and $mp.AntivirusEnabled)
$rtpOn = [bool]($mp -and $mp.RealTimeProtectionEnabled)
$sigAge = if ($mp -and $null -ne $mp.AntivirusSignatureAge) { [int]$mp.AntivirusSignatureAge } else { -1 }

$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
$blOn = [bool]($bl -and ($bl.ProtectionStatus -eq 'On' -or $bl.ProtectionStatus -eq 1))

$usbReg = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR').Start
$usbPol = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices').Deny_All
$usbLocked = ($usbReg -eq 4 -or $usbPol -eq 1)

$risky = @(21, 22, 23, 445, 3389, 5900)
$openPorts = @(Get-NetTCPConnection -State Listen | Where-Object { $risky -contains $_.LocalPort } | Select-Object -ExpandProperty LocalPort -Unique)
$startupCount = @(Get-CimInstance Win32_StartupCommand).Count

$score = 100
if (-not ($avOn -and $rtpOn)) { $score -= 30 }
if ($sigAge -gt 7) { $score -= 10 }
if ($fwEnabledCount -lt 3) { $score -= 20 }
if (-not $blOn) { $score -= 15 }
if (-not $usbLocked) { $score -= 5 }
if ($openPorts.Count -gt 0) { $score -= [math]::Min(20, $openPorts.Count * 5) }
if ($score -lt 0) { $score = 0 }
$grade = if ($score -ge 90) { 'A' } elseif ($score -ge 75) { 'B' } elseif ($score -ge 60) { 'C' } else { 'D' }

@{
  hostname = $pc
  username = $user
  os = $os
  uptimeHours = $uptimeHrs
  defenderAv = $avOn
  defenderRealtime = $rtpOn
  signatureAgeDays = $sigAge
  firewallDomain = $fwDomain
  firewallPrivate = $fwPrivate
  firewallPublic = $fwPublic
  bitlocker = $blOn
  usbLocked = $usbLocked
  openPorts = $openPorts
  startupCount = $startupCount
  score = $score
  grade = $grade
  checkedAt = (Get-Date).ToString('o')
} | ConvertTo-Json -Depth 3 -Compress
"#;
      let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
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
      Ok("{\"hostname\":\"Workstation\",\"username\":\"analyst\",\"os\":\"Non-Windows Dev\",\"uptimeHours\":0,\"defenderAv\":true,\"defenderRealtime\":true,\"signatureAgeDays\":0,\"firewallDomain\":true,\"firewallPrivate\":true,\"firewallPublic\":true,\"bitlocker\":true,\"usbLocked\":false,\"openPorts\":[],\"startupCount\":0,\"score\":95,\"grade\":\"A\",\"checkedAt\":\"\"}".into())
    }
  }).await.map_err(|e| e.to_string())?
}


#[tauri::command]
async fn scan_open_ports() -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x08000000;
      let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$riskMap = @{
  21   = @{ svc = 'FTP'; risk = 'High'; tip = 'Cleartext file transfer; disable or use SFTP.' }
  22   = @{ svc = 'SSH'; risk = 'Medium'; tip = 'Restrict to trusted IPs or VPN; use key auth.' }
  23   = @{ svc = 'Telnet'; risk = 'Critical'; tip = 'Unencrypted remote shell; disable immediately.' }
  80   = @{ svc = 'HTTP'; risk = 'Low'; tip = 'Prefer HTTPS (443) for production services.' }
  135  = @{ svc = 'RPC'; risk = 'Medium'; tip = 'Ensure firewall blocks external inbound traffic.' }
  139  = @{ svc = 'NetBIOS'; risk = 'High'; tip = 'Disable NetBIOS over TCP/IP on untrusted networks.' }
  445  = @{ svc = 'SMB'; risk = 'Critical'; tip = 'High ransomware/lateral-movement risk; block inbound 445 on Public/external networks.' }
  1433 = @{ svc = 'MSSQL'; risk = 'High'; tip = 'Never expose database ports directly to the network.' }
  3306 = @{ svc = 'MySQL'; risk = 'High'; tip = 'Bind to 127.0.0.1 unless remote access is secured.' }
  3389 = @{ svc = 'RDP'; risk = 'Critical'; tip = 'Disable if unused, or require VPN + NLA + MFA.' }
  5432 = @{ svc = 'PostgreSQL'; risk = 'High'; tip = 'Restrict to localhost or private subnet.' }
  5900 = @{ svc = 'VNC'; risk = 'High'; tip = 'Weak default security; tunnel over SSH/VPN.' }
  8080 = @{ svc = 'HTTP-Alt'; risk = 'Low'; tip = 'Check whether dev server should stay running.' }
}
$conns = Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | Select-Object -First 40
$rows = @()
foreach ($c in $conns) {
  $p = [int]$c.LocalPort
  $proc = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
  if (-not $proc) { $proc = 'System' }
  $info = $riskMap[$p]
  $svc = if ($info) { $info.svc } else { 'TCP Service' }
  $risk = if ($info) { $info.risk } else { 'Info' }
  $tip = if ($info) { $info.tip } else { 'Review if this listening service is required.' }
  $addr = if ($c.LocalAddress) { $c.LocalAddress } else { '*' }
  $rows += @{ port = $p; address = $addr; process = $proc; service = $svc; risk = $risk; recommendation = $tip }
}
ConvertTo-Json -InputObject @($rows) -Depth 3 -Compress
"#;
      let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
      if out.status.success() {
        let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if txt.is_empty() { "[]".into() } else { txt });
      }
      return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    #[cfg(not(target_os = "windows"))]
    {
      Ok("[{\"port\":445,\"address\":\"0.0.0.0\",\"process\":\"System\",\"service\":\"SMB\",\"risk\":\"Critical\",\"recommendation\":\"Block inbound 445 on untrusted networks.\"}]".into())
    }
  }).await.map_err(|e| e.to_string())?
}


#[tauri::command]
async fn scan_startup_items() -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x08000000;
      let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$items = @(Get-CimInstance Win32_StartupCommand | Select-Object -First 40)
$rows = @()
foreach ($it in $items) {
  $cmd = [string]$it.Command
  $lower = $cmd.ToLower()
  $risk = 'Normal'
  if ($lower -match 'powershell|encodedcommand|wscript|cscript|mshta|\.vbs|\.bat|\.ps1|\\temp\\|\\appdata\\roaming') {
    $risk = 'High'
  }
  $rows += @{
    name = [string]$it.Name
    command = $cmd
    location = [string]$it.Location
    user = [string]$it.User
    risk = $risk
  }
}
ConvertTo-Json -InputObject @($rows) -Depth 3 -Compress
"#;
      let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
      if out.status.success() {
        let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if txt.is_empty() { "[]".into() } else { txt });
      }
      return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    #[cfg(not(target_os = "windows"))]
    {
      Ok("[{\"name\":\"DevStartupCheck\",\"command\":\"Sample startup entry\",\"location\":\"HKCU\",\"user\":\"analyst\",\"risk\":\"Normal\"}]".into())
    }
  }).await.map_err(|e| e.to_string())?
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
      get_cloud_sync_config,
      check_for_app_update,
      download_and_run_update,
      scan_laptop_security,
      set_usb_storage_lock,
      list_usb_drives,
      apply_laptop_fix,
      list_recent_files,
      set_file_block,
      fetch_leads_from_url,
      get_endpoint_posture,
      append_audit_event,
      read_audit_log,
      scan_open_ports,
      scan_startup_items
    ])
    .run(tauri::generate_context!())
    .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn json_escape_handles_quotes_and_newlines() {
    let raw = "alert \"445\"\nline2\\end";
    let escaped = json_escape_str(raw);
    assert_eq!(escaped, "alert \\\"445\\\"\\nline2\\\\end");
  }

  #[test]
  fn audit_log_uses_jsonl_filename() {
    let p = audit_log_path();
    assert_eq!(p.file_name().and_then(|n| n.to_str()), Some("audit_log.jsonl"));
  }

  #[test]
  fn shared_state_path_ends_with_json() {
    let p = shared_state_path();
    assert_eq!(p.file_name().and_then(|n| n.to_str()), Some("shared_state.json"));
  }
}
