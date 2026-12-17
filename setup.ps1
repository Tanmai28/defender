# Sets up the Agentic SOC on a Windows computer, in one command, from the project folder:
#     powershell -ExecutionPolicy Bypass -File .\setup.ps1
# Safe to run again. It changes nothing outside this folder.

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Say($text) { Write-Host "  $text" }

# Python 3.10 or newer
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) { throw "Python is not installed. Install Python 3.10 or newer from https://www.python.org and run this again." }
$version = & python -c "import sys; print('%d.%d' % sys.version_info[:2])"
if ([version]$version -lt [version]"3.10") { throw "Python $version is too old. Install Python 3.10 or newer." }
Say "Python $version"

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Say "Creating the virtual environment..."
    & python -m venv .venv
}
Say "Installing the Python packages..."
& .\.venv\Scripts\python.exe -m pip install --quiet --disable-pip-version-check --require-hashes -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Installing the Python packages failed. The reason is above." }

# Node.js builds the web pages
if (Get-Command npm -ErrorAction SilentlyContinue) {
    Say "Building the web pages..."
    Push-Location web
    if (-not (Test-Path "node_modules")) { & npm ci --ignore-scripts --no-fund --no-audit | Out-Null }
    & npm run build | Out-Null
    if ($LASTEXITCODE -ne 0) { Pop-Location; throw "Building the web pages failed. Run 'npm run build' in the web folder to see why." }
    Pop-Location
} elseif (-not (Test-Path "web\dist\index.html")) {
    throw "Node.js is needed to build the web pages. Install it from https://nodejs.org and run this again."
} else {
    Say "Node.js is not installed: using the web pages that are already built."
}

# Docker runs Wazuh, the open-source SIEM
if (Get-Command docker -ErrorAction SilentlyContinue) { Say "Docker found." }
else { Say "Docker is not installed. The SOC runs without Wazuh until it is (https://www.docker.com/products/docker-desktop)." }

# The AI provider
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Say "Created .env. Open it and set LLM_BASE_URL, LLM_API_KEY and LLM_MODELS before using the AI agents."
} else {
    Say ".env exists."
}

Say ""
Say "Ready. Start the SOC with:   .\.venv\Scripts\python.exe run.py"
Say "For an attacker on another machine, add:   --listen 0.0.0.0"
