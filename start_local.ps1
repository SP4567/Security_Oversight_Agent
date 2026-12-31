# Starts the local Security Oversight Agent with Nemotron 3.5 Lightning enabled.
# Usage: .\start_local.ps1
# Your NVIDIA_API_KEY is entered masked and kept strictly in this process memory.

$ErrorActionPreference = "Stop"

Write-Host "=== Security Oversight Agent — Local Starter ===" -ForegroundColor Cyan

# Prompt masked NVIDIA API key if not already set in environment / .env
if (-not $env:NVIDIA_API_KEY -and -not (Test-Path ".env")) {
    $secureKey = Read-Host "Paste NVIDIA_API_KEY (hidden, Enter to skip)" -AsSecureString
    if ($secureKey.Length -gt 0) {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureKey)
        try {
            $env:NVIDIA_API_KEY = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        } finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}

if ($env:NVIDIA_API_KEY) {
    $env:SECURITY_OVERSIGHT_JUDGE_PROVIDER = "nvidia"
    $env:SECURITY_OVERSIGHT_ENABLE_REMOTE_JUDGE = "true"
    Write-Host "Nemotron 3.5 Lightning: ENABLED (nvidia/nemotron-3.5-lightning-30b-a3b)" -ForegroundColor Green
} else {
    Write-Host "Nemotron 3.5 Lightning: disabled (no NVIDIA_API_KEY provided)" -ForegroundColor Yellow
}

# Generate fresh CSPRNG tokens for this session
$env:PROVIDER_TOKEN = (python -m oversight.cli generate-token).Trim()
$env:REVIEWER_TOKEN = (python -m oversight.cli generate-token).Trim()
$env:SECURITY_OVERSIGHT_APPROVAL_SECRET = (python -m oversight.cli generate-token).Trim()

$env:SECURITY_OVERSIGHT_API_TOKENS = (
    @{ $env:PROVIDER_TOKEN = "team-a" } | ConvertTo-Json -Compress
)
$env:SECURITY_OVERSIGHT_REVIEWER_TOKENS = (
    @{
        $env:REVIEWER_TOKEN = @{
            reviewer_id = "you@local"
            scopes      = @("team-a")
        }
    } | ConvertTo-Json -Depth 4 -Compress
)
$env:SECURITY_OVERSIGHT_STATE_DB = ".\data\state.sqlite3"
$env:SECURITY_OVERSIGHT_AUDIT_LOG = ".\data\audit.jsonl"
$env:SECURITY_OVERSIGHT_ENABLE_CONSOLE = "true"

Write-Host ""
Write-Host "Console URL    : http://127.0.0.1:8080/console"
Write-Host "PROVIDER_TOKEN : $env:PROVIDER_TOKEN"
Write-Host "REVIEWER_TOKEN : $env:REVIEWER_TOKEN"
Write-Host ""

python -m uvicorn oversight.api:create_app --factory --host 127.0.0.1 --port 8080 --no-server-header
