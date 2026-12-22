# ThreatNexa — Cloud Installer Builder (Tauri + GitHub Actions)

This repository builds all **4 separate native installers** (`.msi` and `-setup.exe` for Windows, `.dmg` for macOS) automatically in the cloud—no Rust or build tools needed on your laptop.

## How to Get Your `.msi` & `.exe` Installers in 3 Minutes
1. Create a free repository on [GitHub](https://github.com/new).
2. Upload all files from this folder (make sure `.github/workflows/build-installers.yml` is included).
3. Open the **Actions** tab in your GitHub repository → click **Build ThreatNexa Installers** → **Run workflow** (or wait ~3–5 minutes for the automatic push build to finish).
4. Scroll to **Artifacts** at the bottom of the workflow run and download:
   - `ThreatNexa-admin-windows-latest` (`.msi` & `-setup.exe`)
   - `ThreatNexa-level1-windows-latest` (`.msi` & `-setup.exe`)
   - `ThreatNexa-level2-windows-latest` (`.msi` & `-setup.exe`)
   - `ThreatNexa-level3-windows-latest` (`.msi` & `-setup.exe`)
   - (Plus macOS `.dmg` installers!)
