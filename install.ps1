$ErrorActionPreference = "Stop"

$RepoUrl = if ($env:GEMINI_HANDOFF_REPO) { $env:GEMINI_HANDOFF_REPO } else { "https://github.com/Sansi-06/gemini-handoff-mcp.git" }
$InstallDir = if ($env:GEMINI_HANDOFF_DIR) { $env:GEMINI_HANDOFF_DIR } else { Join-Path $env:USERPROFILE ".gemini-handoff-mcp" }

Write-Host "[gemini-handoff] Checking Node.js >= 22..."
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
  Write-Error "Node.js is not installed. Please install Node.js >= 22 from https://nodejs.org/"
  exit 1
}

$nodeMajor = [int]((node -p "process.versions.node.split('.')[0]").Trim())
if ($nodeMajor -lt 22) {
  Write-Error "Node.js >= 22 is required (detected $(node -v))."
  exit 1
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
  Write-Error "git is required to install gemini-handoff-mcp."
  exit 1
}

if (Test-Path (Join-Path $InstallDir ".git")) {
  Write-Host "[gemini-handoff] Updating existing installation in $InstallDir..."
  git -C $InstallDir pull --ff-only
} else {
  Write-Host "[gemini-handoff] Cloning $RepoUrl to $InstallDir..."
  git clone --depth 1 $RepoUrl $InstallDir
}

Write-Host "[gemini-handoff] Linking 'gemini-handoff' CLI..."
$linked = $false
try {
  npm --prefix $InstallDir link | Out-Null
  $linked = $true
  Write-Host "[gemini-handoff] Linked globally via npm link."
} catch {
  $binDir = Join-Path $env:LOCALAPPDATA "gemini-handoff\bin"
  New-Item -ItemType Directory -Force -Path $binDir | Out-Null
  $shim = Join-Path $binDir "gemini-handoff.cmd"
  Set-Content -Path $shim -Encoding ASCII -Value "@echo off`r`nnode `"$InstallDir\cli\handoff-cli.mjs`" %*`r`n"
  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if (-not $userPath -or -not ($userPath.Split(";") -contains $binDir)) {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$binDir".Trim(";"), "User")
    $env:Path = "$env:Path;$binDir"
  }
  Write-Host "[gemini-handoff] Installed shim to $shim (added to User PATH)."
}

$envFile = Join-Path $InstallDir ".env"
if (-not (Test-Path $envFile)) {
  node (Join-Path $InstallDir "cli\handoff-cli.mjs") init-env --out $envFile
}

if (-not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
  Write-Host "[gemini-handoff] Note: 'cloudflared' was not found. Install via 'winget install Cloudflare.cloudflared' for HTTPS tunnels, or run 'gemini-handoff up --no-tunnel'."
}

Write-Host ""
Write-Host "[gemini-handoff] Ready! Next steps:"
Write-Host "  1. Start server + tunnel:  gemini-handoff up"
Write-Host "  2. Scan local extensions:  gemini-handoff scan"
Write-Host "  3. Open local console:     http://127.0.0.1:8787/ui/extensions"
