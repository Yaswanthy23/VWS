<#
.SYNOPSIS
    Securely authenticates as the VWS ai_operator user and launches Antigravity IDE
    with VWS_MCP_TOKEN scoped strictly to the Antigravity process environment.

.DESCRIPTION
    - Verifies Antigravity IDE is closed before launching.
    - Verifies mcp_config.json uses stdio for vws-mcp without hardcoded tokens or overrides.
    - Verifies the VWS backend is reachable.
    - Prompts securely for VWS credentials (password is never echoed or persisted).
    - Authenticates via POST /api/v1/auth/login and verifies role == 'ai_operator'.
    - Passes JWT via process environment inheritance ($env:VWS_MCP_TOKEN), never CLI args.
    - Waits for Antigravity IDE to exit, then revokes the session via POST /api/v1/auth/logout.
#>

[CmdletBinding()]
param(
    [string]$BackendUrl = "http://127.0.0.1:8000",
    [string]$AntigravityPath = "$env:LOCALAPPDATA\Programs\Antigravity IDE\Antigravity IDE.exe",
    [string]$McpConfigPath = "$env:USERPROFILE\.gemini\antigravity\mcp_config.json"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$BaseUrl = $BackendUrl.TrimEnd("/")

function Invoke-VwsLogout {
    param(
        [string]$ApiBaseUrl,
        [string]$BearerToken
    )
    if ([string]::IsNullOrWhiteSpace($BearerToken)) {
        return
    }
    try {
        $headers = @{ Authorization = "Bearer $BearerToken" }
        $null = Invoke-RestMethod -Method Post -Uri "$ApiBaseUrl/api/v1/auth/logout" -Headers $headers -TimeoutSec 10
        Write-Host "VWS session revoked successfully." -ForegroundColor Green
    }
    catch {
        Write-Warning "Failed to revoke VWS session on logout: $($_.Exception.Message)"
    }
}

# 1. Ensure Antigravity is fully closed (Electron single-instance lock check)
$runningAntigravity = Get-Process -Name "Antigravity IDE" -ErrorAction SilentlyContinue
if ($runningAntigravity) {
    Write-Error "Antigravity IDE is currently running. Close all Antigravity windows before launching with VWS authentication."
    exit 1
}

# 2. Verify Antigravity executable exists
if (-not (Test-Path -LiteralPath $AntigravityPath -PathType Leaf)) {
    Write-Error "Antigravity IDE executable not found at: $AntigravityPath"
    exit 1
}

# 3. Verify mcp_config.json (if present) uses stdio and does not override VWS_MCP_TOKEN or store credentials
if (Test-Path -LiteralPath $McpConfigPath -PathType Leaf) {
    try {
        $rawConfig = Get-Content -LiteralPath $McpConfigPath -Raw -Encoding UTF8
        $mcpConfig = $rawConfig | ConvertFrom-Json
        if ($mcpConfig.mcpServers -and $mcpConfig.mcpServers.'vws-mcp') {
            $vwsServer = $mcpConfig.mcpServers.'vws-mcp'
            $hasUrl = ($null -ne $vwsServer.url) -or ($null -ne $vwsServer.serverUrl)
            $argsText = if ($vwsServer.args) { ($vwsServer.args -join " ") } else { "" }
            if ($hasUrl -or ($argsText -match "streamable-http")) {
                Write-Error "vws-mcp in mcp_config.json is not configured for stdio transport."
                exit 1
            }
            if ($vwsServer.env -and ($vwsServer.env.PSObject.Properties.Name -contains "VWS_MCP_TOKEN")) {
                Write-Error "VWS_MCP_TOKEN must not be defined or overridden in mcp_config.json."
                exit 1
            }
            if ($rawConfig -match "(?i)Bearer\s+|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+") {
                Write-Error "Potential token/credential detected in mcp_config.json. Remove all credentials from mcp_config.json."
                exit 1
            }
        }
    }
    catch {
        Write-Error "Failed to validate mcp_config.json: $($_.Exception.Message)"
        exit 1
    }
}

# 4. Verify backend reachability
try {
    $null = Invoke-RestMethod -Method Get -Uri "$BaseUrl/health" -TimeoutSec 5
}
catch {
    Write-Error "VWS backend at $BaseUrl is not reachable: $($_.Exception.Message)"
    exit 1
}

# 5. Prompt securely for credentials
$username = Read-Host -Prompt "VWS Username (e.g. vws-ai-operator)"
if ([string]::IsNullOrWhiteSpace($username)) {
    Write-Error "Username cannot be empty."
    exit 1
}
$securePassword = Read-Host -Prompt "VWS Password" -AsSecureString

$bstr = [System.IntPtr]::Zero
$plainPassword = $null
$token = $null

try {
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
    $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)

    $loginBody = @{
        username = $username.Trim()
        password = $plainPassword
    } | ConvertTo-Json -Compress

    $loginResponse = Invoke-RestMethod `
        -Method Post `
        -Uri "$BaseUrl/api/v1/auth/login" `
        -ContentType "application/json" `
        -Body $loginBody `
        -TimeoutSec 10
}
catch {
    Write-Error "VWS authentication failed: $($_.Exception.Message)"
    exit 1
}
finally {
    if ($bstr -ne [System.IntPtr]::Zero) {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        $bstr = [System.IntPtr]::Zero
    }
    $plainPassword = $null
    $loginBody = $null
    if ($null -ne $securePassword) {
        $securePassword.Dispose()
    }
}

try {
    $token = $loginResponse.access_token
    $role = $loginResponse.user.role
    if ([string]::IsNullOrWhiteSpace($token)) {
        Write-Error "Login response did not include an access token."
        exit 1
    }

    # 6. Confirm authenticated account has role 'ai_operator'
    if ($role -ne "ai_operator") {
        Write-Error "Authenticated account role is '$role', expected 'ai_operator'. Refusing to launch."
        exit 1
    }

    # 7. Pass JWT via process environment inheritance (never CLI arguments) and wait for exit
    $env:VWS_MCP_TOKEN = $token
    Write-Host "Authenticated as '$($loginResponse.user.username)' (role: $role). Launching Antigravity IDE..." -ForegroundColor Cyan
    $proc = Start-Process -FilePath $AntigravityPath -Wait -PassThru
    Write-Host "Antigravity IDE exited (code $($proc.ExitCode)). Revoking VWS session..." -ForegroundColor Cyan
}
finally {
    Remove-Item -Path Env:VWS_MCP_TOKEN -ErrorAction SilentlyContinue
    Invoke-VwsLogout -ApiBaseUrl $BaseUrl -BearerToken $token
    $token = $null
    $loginResponse = $null
}
