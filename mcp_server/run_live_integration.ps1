<#
.SYNOPSIS
    Hardened standalone read-only live integration test for VWS MCP Server (127.0.0.1:8001/mcp).
.DESCRIPTION
    Reads VWS_TEST_JWT from the inherited process environment, initializes an MCP
    Streamable HTTP session, sends notifications/initialized, executes all 10
    read-only tools, all 5 resources, and both prompts against the live backend,
    validates response structures, and prints a sanitized test report.
    - Compatible with Windows PowerShell 5.1 and PowerShell 7+.
    - Never prints, logs, or saves the JWT, Authorization header, or passwords.
    - Never prints raw HTTP exception bodies or untrusted backend error messages.
    - Never uses fallback VM/image IDs.
    - Performs no mutations.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$McpUrl = "http://127.0.0.1:8001/mcp"
$Token = $env:VWS_TEST_JWT

if ([string]::IsNullOrWhiteSpace($Token)) {
    Write-Host "[ERROR] VWS_TEST_JWT is missing or empty in the current environment." -ForegroundColor Red
    Write-Host "Set `$env:VWS_TEST_JWT in this PowerShell session before running this script."
    exit 1
}

$Token = $Token.Trim()
$script:RequestId = 0
$script:SessionId = $null
$script:Results = New-Object System.Collections.Generic.List[object]

function Test-HasProp {
    param(
        $Obj,
        [Parameter(Mandatory = $true)][string]$Name
    )
    return ($null -ne $Obj -and $null -ne $Obj.PSObject.Properties[$Name])
}

function Test-IsIntLike {
    param($Value)
    if ($null -eq $Value -or $Value -is [bool]) { return $false }
    return ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [int64] -or $Value -is [uint32] -or $Value -is [uint64])
}

function Get-SanitizedHttpCategory {
    param([int]$StatusCode)
    switch ($StatusCode) {
        0   { return "TRANSPORT_ERROR" }
        400 { return "HTTP_400_BAD_REQUEST" }
        401 { return "HTTP_401_UNAUTHORIZED" }
        403 { return "HTTP_403_FORBIDDEN" }
        404 { return "HTTP_404_NOT_FOUND" }
        422 { return "HTTP_422_VALIDATION_ERROR" }
        default {
            if ($StatusCode -ge 500 -and $StatusCode -le 599) { return "HTTP_5XX_SERVER_ERROR" }
            if ($StatusCode -ge 400 -and $StatusCode -le 499) { return "HTTP_4XX_CLIENT_ERROR" }
            return "HTTP_$StatusCode"
        }
    }
}

function Get-SanitizedJsonRpcError {
    param($ErrorObj)
    if ($null -ne $ErrorObj -and (Test-HasProp -Obj $ErrorObj -Name "code") -and (Test-IsIntLike -Value $ErrorObj.code)) {
        return "JSONRPC_ERROR (code=$($ErrorObj.code))"
    }
    return "JSONRPC_ERROR"
}

function Get-ObservableBackendStatus {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    # Strictly match VWSClientError format: "[<3-digit HTTP status> <ErrorCode>] ..."
    $m = [regex]::Match($Text, '^\[(\d{3})\s+[A-Za-z][A-Za-z0-9_]*\]\s')
    if ($m.Success) {
        $code = [int]$m.Groups[1].Value
        if ($code -ge 100 -and $code -le 599) {
            return "$code"
        }
    }
    return $null
}

function Get-ExceptionHttpStatus {
    param($ErrorRecord)
    $exc = $ErrorRecord.Exception
    if ($null -eq $exc) { return 0 }

    # Windows PowerShell 5.1 (WebException) and PowerShell 7+ (HttpResponseException)
    if (Test-HasProp -Obj $exc -Name "Response") {
        $resp = $exc.Response
        if ($null -ne $resp -and (Test-HasProp -Obj $resp -Name "StatusCode")) {
            try {
                return [int]$resp.StatusCode
            }
            catch {
                return 0
            }
        }
    }
    return 0
}

function Invoke-McpJsonRpc {
    param(
        [Parameter(Mandatory = $true)][string]$Method,
        [hashtable]$Params = $null,
        [switch]$IsNotification
    )

    $headers = @{
        "Authorization" = "Bearer $Token"
        "Accept"        = "application/json, text/event-stream"
        "Content-Type"  = "application/json"
    }
    if (-not [string]::IsNullOrWhiteSpace($script:SessionId)) {
        $headers["Mcp-Session-Id"] = $script:SessionId
    }

    $expectedId = $null
    $payload = @{
        "jsonrpc" = "2.0"
        "method"  = $Method
    }
    if (-not $IsNotification) {
        $script:RequestId++
        $expectedId = $script:RequestId
        $payload["id"] = $expectedId
    }
    if ($null -ne $Params) {
        $payload["params"] = $Params
    }

    $bodyJson = $payload | ConvertTo-Json -Depth 10 -Compress

    try {
        $resp = Invoke-WebRequest -Uri $McpUrl -Method Post -Headers $headers -Body $bodyJson -UseBasicParsing -TimeoutSec 30
        foreach ($key in $resp.Headers.Keys) {
            if ($key -ieq "Mcp-Session-Id" -and -not [string]::IsNullOrWhiteSpace($resp.Headers[$key])) {
                $script:SessionId = [string]$resp.Headers[$key]
            }
        }

        $statusCode = [int]$resp.StatusCode

        if ($IsNotification) {
            if ($statusCode -ne 202) {
                return [pscustomobject]@{
                    McpHttpStatus = $statusCode
                    ExpectedId    = $null
                    Body          = $null
                    ErrorCategory = (Get-SanitizedHttpCategory -StatusCode $statusCode)
                }
            }
            return [pscustomobject]@{
                McpHttpStatus = $statusCode
                ExpectedId    = $null
                Body          = $null
                ErrorCategory = $null
            }
        }

        $parsed = $null
        $raw = $resp.Content
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
            $trimmed = $raw.Trim()
            if ($trimmed.StartsWith("{")) {
                $parsed = $trimmed | ConvertFrom-Json
            }
            else {
                # Parse SSE (text/event-stream) frames if returned by Streamable HTTP
                $dataLines = @($trimmed -split "`r?`n" | Where-Object { $_ -like "data:*" } | ForEach-Object { $_.Substring(5).Trim() })
                if ($dataLines.Count -gt 0) {
                    $parsed = ($dataLines[-1]) | ConvertFrom-Json
                }
            }
        }

        if ($null -eq $parsed -or -not (Test-HasProp -Obj $parsed -Name "jsonrpc") -or $parsed.jsonrpc -ne "2.0") {
            return [pscustomobject]@{
                McpHttpStatus = $statusCode
                ExpectedId    = $expectedId
                Body          = $null
                ErrorCategory = "INVALID_JSONRPC_ENVELOPE"
            }
        }

        if (-not (Test-HasProp -Obj $parsed -Name "id") -or $null -eq $parsed.id -or [string]$parsed.id -ne [string]$expectedId) {
            return [pscustomobject]@{
                McpHttpStatus = $statusCode
                ExpectedId    = $expectedId
                Body          = $null
                ErrorCategory = "JSONRPC_ID_MISMATCH"
            }
        }

        return [pscustomobject]@{
            McpHttpStatus = $statusCode
            ExpectedId    = $expectedId
            Body          = $parsed
            ErrorCategory = $null
        }
    }
    catch {
        $httpStatus = Get-ExceptionHttpStatus -ErrorRecord $_
        $category = if ($httpStatus -gt 0) { Get-SanitizedHttpCategory -StatusCode $httpStatus } else { "TRANSPORT_OR_PARSE_ERROR" }
        return [pscustomobject]@{
            McpHttpStatus = $httpStatus
            ExpectedId    = $expectedId
            Body          = $null
            ErrorCategory = $category
        }
    }
}

function Add-ReportRow {
    param(
        [string]$Kind,
        [string]$Name,
        [string]$Status,
        [string]$McpHttpStatus,
        [string]$BackendHttpStatus,
        [string]$Detail
    )
    $script:Results.Add([pscustomobject]@{
        Kind              = $Kind
        Name              = $Name
        Status            = $Status
        McpHttpStatus     = $McpHttpStatus
        BackendHttpStatus = $BackendHttpStatus
        Detail            = $Detail
    })
}

function Unwrap-ToolResult {
    param($RpcBody)
    if ($null -eq $RpcBody -or -not (Test-HasProp -Obj $RpcBody -Name "result") -or $null -eq $RpcBody.result) {
        return $null
    }
    $res = $RpcBody.result
    if ((Test-HasProp -Obj $res -Name "structuredContent") -and $null -ne $res.structuredContent) {
        if ((Test-HasProp -Obj $res.structuredContent -Name "result")) {
            return ,$res.structuredContent.result
        }
        return ,$res.structuredContent
    }
    if ((Test-HasProp -Obj $res -Name "content") -and @($res.content).Count -gt 0) {
        $items = @($res.content)
        if ($items.Count -eq 1 -and (Test-HasProp -Obj $items[0] -Name "text") -and -not [string]::IsNullOrWhiteSpace($items[0].text)) {
            try { return ,($items[0].text | ConvertFrom-Json) } catch { return $items[0].text }
        }
        $parsedItems = @()
        foreach ($item in $items) {
            if ((Test-HasProp -Obj $item -Name "text") -and -not [string]::IsNullOrWhiteSpace($item.text)) {
                try { $parsedItems += ($item.text | ConvertFrom-Json) } catch { $parsedItems += $item.text }
            }
        }
        return ,$parsedItems
    }
    return $null
}

function Test-ToolSchema {
    param(
        [string]$ToolName,
        $Data
    )
    switch ($ToolName) {
        "vws_list_vms" {
            return ($Data -is [System.Array])
        }
        "vws_get_vm" {
            return (
                $Data -is [PSCustomObject] -and
                (Test-HasProp -Obj $Data -Name "id") -and (Test-IsIntLike -Value $Data.id) -and
                (Test-HasProp -Obj $Data -Name "name") -and ($Data.name -is [string]) -and
                (Test-HasProp -Obj $Data -Name "vmx_path") -and ($Data.vmx_path -is [string]) -and
                (Test-HasProp -Obj $Data -Name "status") -and ($Data.status -is [string]) -and
                (Test-HasProp -Obj $Data -Name "cpus") -and (Test-IsIntLike -Value $Data.cpus) -and
                (Test-HasProp -Obj $Data -Name "memory_mb") -and (Test-IsIntLike -Value $Data.memory_mb) -and
                (Test-HasProp -Obj $Data -Name "guest_os") -and ($Data.guest_os -is [string]) -and
                (Test-HasProp -Obj $Data -Name "ownership_status") -and ($Data.ownership_status -is [string]) -and
                (Test-HasProp -Obj $Data -Name "inventory_status") -and ($Data.inventory_status -is [string])
            )
        }
        "vws_get_vm_status" {
            return (
                $Data -is [PSCustomObject] -and
                (Test-HasProp -Obj $Data -Name "id") -and (Test-IsIntLike -Value $Data.id) -and
                (Test-HasProp -Obj $Data -Name "name") -and ($Data.name -is [string]) -and
                (Test-HasProp -Obj $Data -Name "vmx_path") -and ($Data.vmx_path -is [string]) -and
                (Test-HasProp -Obj $Data -Name "status") -and ($Data.status -is [string]) -and
                (Test-HasProp -Obj $Data -Name "cpus") -and (Test-IsIntLike -Value $Data.cpus) -and
                (Test-HasProp -Obj $Data -Name "memory_mb") -and (Test-IsIntLike -Value $Data.memory_mb) -and
                (Test-HasProp -Obj $Data -Name "guest_os") -and ($Data.guest_os -is [string]) -and
                (Test-HasProp -Obj $Data -Name "ownership_status") -and ($Data.ownership_status -is [string]) -and
                (Test-HasProp -Obj $Data -Name "inventory_status") -and ($Data.inventory_status -is [string]) -and
                (Test-HasProp -Obj $Data -Name "created_at") -and ($Data.created_at -is [string] -or $Data.created_at -is [datetime]) -and
                (Test-HasProp -Obj $Data -Name "updated_at") -and ($Data.updated_at -is [string] -or $Data.updated_at -is [datetime]) -and
                (-not (Test-HasProp -Obj $Data -Name "description") -or $null -eq $Data.description -or ($Data.description -is [string])) -and
                (-not (Test-HasProp -Obj $Data -Name "disk_gb") -or $null -eq $Data.disk_gb -or (Test-IsIntLike -Value $Data.disk_gb)) -and
                (-not (Test-HasProp -Obj $Data -Name "disk_physical_bytes") -or $null -eq $Data.disk_physical_bytes -or (Test-IsIntLike -Value $Data.disk_physical_bytes)) -and
                (-not (Test-HasProp -Obj $Data -Name "source_image_id") -or $null -eq $Data.source_image_id -or (Test-IsIntLike -Value $Data.source_image_id)) -and
                (-not (Test-HasProp -Obj $Data -Name "inventory_detail") -or $null -eq $Data.inventory_detail -or ($Data.inventory_detail -is [string]))
            )
        }
        "vws_scan_discovery" {
            return (
                $Data -is [PSCustomObject] -and
                (Test-HasProp -Obj $Data -Name "scanned_directories") -and ($Data.scanned_directories -is [System.Array]) -and
                (Test-HasProp -Obj $Data -Name "total_found") -and (Test-IsIntLike -Value $Data.total_found) -and
                (Test-HasProp -Obj $Data -Name "vms") -and ($Data.vms -is [System.Array])
            )
        }
        "vws_get_installation_status" {
            return (
                $Data -is [PSCustomObject] -and
                (Test-HasProp -Obj $Data -Name "id") -and (Test-IsIntLike -Value $Data.id) -and
                (Test-HasProp -Obj $Data -Name "vm_id") -and (Test-IsIntLike -Value $Data.vm_id) -and
                (Test-HasProp -Obj $Data -Name "status") -and ($Data.status -is [string]) -and
                (Test-HasProp -Obj $Data -Name "hostname") -and ($Data.hostname -is [string]) -and
                (Test-HasProp -Obj $Data -Name "username") -and ($Data.username -is [string]) -and
                (Test-HasProp -Obj $Data -Name "instance_id") -and ($Data.instance_id -is [string])
            )
        }
        "vws_list_images" {
            return (
                $Data -is [PSCustomObject] -and
                (Test-HasProp -Obj $Data -Name "total") -and (Test-IsIntLike -Value $Data.total) -and
                (Test-HasProp -Obj $Data -Name "images") -and ($Data.images -is [System.Array])
            )
        }
        "vws_get_image" {
            return (
                $Data -is [PSCustomObject] -and
                (Test-HasProp -Obj $Data -Name "id") -and (Test-IsIntLike -Value $Data.id) -and
                (Test-HasProp -Obj $Data -Name "name") -and ($Data.name -is [string]) -and
                (Test-HasProp -Obj $Data -Name "os_type") -and ($Data.os_type -is [string]) -and
                (Test-HasProp -Obj $Data -Name "os_version") -and ($Data.os_version -is [string]) -and
                (Test-HasProp -Obj $Data -Name "image_version") -and ($Data.image_version -is [string]) -and
                (Test-HasProp -Obj $Data -Name "virtual_disk_size") -and (Test-IsIntLike -Value $Data.virtual_disk_size) -and
                (Test-HasProp -Obj $Data -Name "physical_disk_size") -and (Test-IsIntLike -Value $Data.physical_disk_size) -and
                (Test-HasProp -Obj $Data -Name "status") -and ($Data.status -is [string]) -and
                (Test-HasProp -Obj $Data -Name "validation_status") -and ($Data.validation_status -is [string]) -and
                (Test-HasProp -Obj $Data -Name "dependent_vm_count") -and (Test-IsIntLike -Value $Data.dependent_vm_count)
            )
        }
        "vws_list_audit_logs" {
            return ($Data -is [System.Array])
        }
        "vws_get_host_inventory" {
            return (
                $Data -is [PSCustomObject] -and
                (Test-HasProp -Obj $Data -Name "os_name") -and ($Data.os_name -is [string]) -and
                (Test-HasProp -Obj $Data -Name "hostname") -and ($Data.hostname -is [string]) -and
                (Test-HasProp -Obj $Data -Name "cpu_logical_processors") -and (Test-IsIntLike -Value $Data.cpu_logical_processors) -and
                (Test-HasProp -Obj $Data -Name "memory_total_mb") -and (Test-IsIntLike -Value $Data.memory_total_mb) -and
                (Test-HasProp -Obj $Data -Name "storage_volumes") -and ($Data.storage_volumes -is [System.Array]) -and
                (Test-HasProp -Obj $Data -Name "vmware") -and ($Data.vmware -is [PSCustomObject]) -and
                (Test-HasProp -Obj $Data.vmware -Name "installed") -and ($Data.vmware.installed -is [bool]) -and
                (Test-HasProp -Obj $Data -Name "network_adapters") -and ($Data.network_adapters -is [System.Array])
            )
        }
        "vws_get_readiness" {
            return (
                $Data -is [PSCustomObject] -and
                (Test-HasProp -Obj $Data -Name "overall_status") -and ($Data.overall_status -in @("PASS", "WARN", "FAIL")) -and
                (Test-HasProp -Obj $Data -Name "can_run_vm_operations") -and ($Data.can_run_vm_operations -is [bool]) -and
                (Test-HasProp -Obj $Data -Name "checks") -and ($Data.checks -is [System.Array])
            )
        }
        default {
            return ($null -ne $Data)
        }
    }
}

function Invoke-ToolCheck {
    param(
        [string]$ToolName,
        [hashtable]$Arguments = @{}
    )
    $resp = Invoke-McpJsonRpc -Method "tools/call" -Params @{
        name      = $ToolName
        arguments = $Arguments
    }

    if ($null -ne $resp.ErrorCategory) {
        Add-ReportRow -Kind "Tool" -Name $ToolName -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail $resp.ErrorCategory
        return $null
    }
    if ((Test-HasProp -Obj $resp.Body -Name "error") -and $null -ne $resp.Body.error) {
        $errDetail = Get-SanitizedJsonRpcError -ErrorObj $resp.Body.error
        Add-ReportRow -Kind "Tool" -Name $ToolName -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail $errDetail
        return $null
    }
    if (-not (Test-HasProp -Obj $resp.Body -Name "result") -or $null -eq $resp.Body.result) {
        Add-ReportRow -Kind "Tool" -Name $ToolName -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail "MISSING_RESULT"
        return $null
    }

    $isToolError = ((Test-HasProp -Obj $resp.Body.result -Name "isError") -and $resp.Body.result.isError -eq $true)
    if ($isToolError) {
        $errText = ""
        if ((Test-HasProp -Obj $resp.Body.result -Name "content") -and @($resp.Body.result.content).Count -gt 0) {
            $firstContent = @($resp.Body.result.content)[0]
            if (Test-HasProp -Obj $firstContent -Name "text") {
                $errText = [string]$firstContent.text
            }
        }
        $obsBackend = Get-ObservableBackendStatus -Text $errText
        $backendCol = if ($null -ne $obsBackend) { $obsBackend } else { "Not observable" }
        $cat = if ($null -ne $obsBackend) { Get-SanitizedHttpCategory -StatusCode ([int]$obsBackend) } else { "MCP_TOOL_ERROR" }
        Add-ReportRow -Kind "Tool" -Name $ToolName -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus $backendCol -Detail $cat
        return $null
    }

    $data = Unwrap-ToolResult -RpcBody $resp.Body
    if (-not (Test-ToolSchema -ToolName $ToolName -Data $data)) {
        Add-ReportRow -Kind "Tool" -Name $ToolName -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail "MALFORMED_RESULT_STRUCTURE"
        return $null
    }

    $detail = "OK"
    if ($data -is [System.Array] -and $data.Count -eq 0) {
        $detail = "OK (empty list)"
    }
    elseif ($ToolName -eq "vws_list_images" -and @($data.images).Count -eq 0) {
        $detail = "OK (0 images)"
    }

    Add-ReportRow -Kind "Tool" -Name $ToolName -Status "PASSED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail $detail
    return ,$data
}

function Invoke-ResourceCheck {
    param(
        [string]$Uri,
        [string]$SchemaType
    )
    $resp = Invoke-McpJsonRpc -Method "resources/read" -Params @{ uri = $Uri }
    if ($null -ne $resp.ErrorCategory) {
        Add-ReportRow -Kind "Resource" -Name $Uri -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail $resp.ErrorCategory
        return
    }
    if ((Test-HasProp -Obj $resp.Body -Name "error") -and $null -ne $resp.Body.error) {
        $errDetail = Get-SanitizedJsonRpcError -ErrorObj $resp.Body.error
        Add-ReportRow -Kind "Resource" -Name $Uri -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail $errDetail
        return
    }
    if (-not (Test-HasProp -Obj $resp.Body -Name "result") -or $null -eq $resp.Body.result -or -not (Test-HasProp -Obj $resp.Body.result -Name "contents") -or @($resp.Body.result.contents).Count -eq 0) {
        Add-ReportRow -Kind "Resource" -Name $Uri -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail "MISSING_RESOURCE_CONTENTS"
        return
    }

    $first = @($resp.Body.result.contents)[0]
    if (-not (Test-HasProp -Obj $first -Name "text") -or [string]::IsNullOrWhiteSpace($first.text)) {
        Add-ReportRow -Kind "Resource" -Name $Uri -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail "EMPTY_RESOURCE_TEXT"
        return
    }

    $parsedJson = $null
    try {
        $parsedJson = $first.text | ConvertFrom-Json
    }
    catch {
        Add-ReportRow -Kind "Resource" -Name $Uri -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail "INVALID_RESOURCE_JSON"
        return
    }

    $valid = $false
    $detail = "OK"
    switch ($SchemaType) {
        "vm_list" {
            $valid = ($parsedJson -is [System.Array])
            if ($valid -and $parsedJson.Count -eq 0) { $detail = "OK (empty list)" }
        }
        "vm_detail" {
            $valid = ($parsedJson -is [PSCustomObject] -and (Test-HasProp -Obj $parsedJson -Name "id") -and (Test-IsIntLike -Value $parsedJson.id))
        }
        "readiness" {
            $valid = (
                $parsedJson -is [PSCustomObject] -and
                (Test-HasProp -Obj $parsedJson -Name "overall_status") -and ($parsedJson.overall_status -in @("PASS", "WARN", "FAIL")) -and
                (Test-HasProp -Obj $parsedJson -Name "can_run_vm_operations") -and ($parsedJson.can_run_vm_operations -is [bool]) -and
                (Test-HasProp -Obj $parsedJson -Name "checks") -and ($parsedJson.checks -is [System.Array])
            )
        }
        "audit_list" {
            $valid = ($parsedJson -is [System.Array])
            if ($valid -and $parsedJson.Count -eq 0) { $detail = "OK (empty list)" }
        }
        "image_list" {
            $valid = (
                $parsedJson -is [PSCustomObject] -and
                (Test-HasProp -Obj $parsedJson -Name "total") -and (Test-IsIntLike -Value $parsedJson.total) -and
                (Test-HasProp -Obj $parsedJson -Name "images") -and ($parsedJson.images -is [System.Array])
            )
            if ($valid -and @($parsedJson.images).Count -eq 0) { $detail = "OK (0 images)" }
        }
    }

    if (-not $valid) {
        Add-ReportRow -Kind "Resource" -Name $Uri -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail "MALFORMED_RESOURCE_STRUCTURE"
        return
    }

    Add-ReportRow -Kind "Resource" -Name $Uri -Status "PASSED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "Not observable" -Detail $detail
}

function Invoke-PromptCheck {
    param(
        [string]$PromptName,
        [hashtable]$Arguments = @{}
    )
    $resp = Invoke-McpJsonRpc -Method "prompts/get" -Params @{
        name      = $PromptName
        arguments = $Arguments
    }
    if ($null -ne $resp.ErrorCategory) {
        Add-ReportRow -Kind "Prompt" -Name $PromptName -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "N/A (local prompt)" -Detail $resp.ErrorCategory
        return
    }
    if ((Test-HasProp -Obj $resp.Body -Name "error") -and $null -ne $resp.Body.error) {
        $errDetail = Get-SanitizedJsonRpcError -ErrorObj $resp.Body.error
        Add-ReportRow -Kind "Prompt" -Name $PromptName -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "N/A (local prompt)" -Detail $errDetail
        return
    }
    $hasMessages = (
        (Test-HasProp -Obj $resp.Body -Name "result") -and
        $null -ne $resp.Body.result -and
        (Test-HasProp -Obj $resp.Body.result -Name "messages") -and
        ($resp.Body.result.messages -is [System.Array]) -and
        @($resp.Body.result.messages).Count -gt 0
    )
    if ($hasMessages) {
        Add-ReportRow -Kind "Prompt" -Name $PromptName -Status "PASSED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "N/A (local prompt)" -Detail "OK ($(@($resp.Body.result.messages).Count) message(s))"
    }
    else {
        Add-ReportRow -Kind "Prompt" -Name $PromptName -Status "FAILED" -McpHttpStatus "$($resp.McpHttpStatus)" -BackendHttpStatus "N/A (local prompt)" -Detail "MISSING_PROMPT_MESSAGES"
    }
}

Write-Host "Initializing MCP Streamable HTTP session at $McpUrl..." -ForegroundColor Cyan
$initResp = Invoke-McpJsonRpc -Method "initialize" -Params @{
    protocolVersion = "2025-03-26"
    capabilities    = @{}
    clientInfo      = @{ name = "vws-live-integration"; version = "1.0" }
}

if ($null -ne $initResp.ErrorCategory -or $null -eq $initResp.Body -or (Test-HasProp -Obj $initResp.Body -Name "error") -or -not (Test-HasProp -Obj $initResp.Body -Name "result")) {
    Write-Host "[FATAL] MCP initialize failed (McpHTTP=$($initResp.McpHttpStatus), Category=$($initResp.ErrorCategory))." -ForegroundColor Red
    exit 1
}

$initResult = $initResp.Body.result
$initValid = (
    ($initResult -is [PSCustomObject]) -and
    (Test-HasProp -Obj $initResult -Name "protocolVersion") -and ($initResult.protocolVersion -is [string]) -and ($initResult.protocolVersion -eq "2025-03-26") -and
    (Test-HasProp -Obj $initResult -Name "capabilities") -and ($initResult.capabilities -is [PSCustomObject]) -and
    (Test-HasProp -Obj $initResult -Name "serverInfo") -and ($initResult.serverInfo -is [PSCustomObject]) -and
    (Test-HasProp -Obj $initResult.serverInfo -Name "name") -and ($initResult.serverInfo.name -is [string]) -and (-not [string]::IsNullOrWhiteSpace($initResult.serverInfo.name)) -and
    (Test-HasProp -Obj $initResult.serverInfo -Name "version") -and ($initResult.serverInfo.version -is [string]) -and (-not [string]::IsNullOrWhiteSpace($initResult.serverInfo.version))
)
if (-not $initValid) {
    Write-Host "[FATAL] MCP initialize returned invalid or incomplete protocolVersion/capabilities/serverInfo (McpHTTP=$($initResp.McpHttpStatus))." -ForegroundColor Red
    exit 1
}

# Send notifications/initialized as a strict JSON-RPC notification (no id, no params)
$notifResp = Invoke-McpJsonRpc -Method "notifications/initialized" -IsNotification
if ($null -ne $notifResp.ErrorCategory) {
    Write-Host "[FATAL] MCP notifications/initialized failed (McpHTTP=$($notifResp.McpHttpStatus), Category=$($notifResp.ErrorCategory))." -ForegroundColor Red
    exit 1
}

# 1. Execute all 10 read-only tools (independent tools continue on any single failure)
$vmsData = Invoke-ToolCheck -ToolName "vws_list_vms" -Arguments @{ sync = $true }

$realVmId = $null
if ($null -ne $vmsData -and $vmsData -is [System.Array] -and $vmsData.Count -gt 0 -and (Test-HasProp -Obj $vmsData[0] -Name "id") -and (Test-IsIntLike -Value $vmsData[0].id)) {
    $realVmId = [int]$vmsData[0].id
}

if ($null -ne $realVmId) {
    $null = Invoke-ToolCheck -ToolName "vws_get_vm" -Arguments @{ vm_id = $realVmId; sync = $true }
    $null = Invoke-ToolCheck -ToolName "vws_get_vm_status" -Arguments @{ vm_id = $realVmId }
}
else {
    Add-ReportRow -Kind "Tool" -Name "vws_get_vm" -Status "NOT_EXECUTED" -McpHttpStatus "N/A" -BackendHttpStatus "N/A" -Detail "No actual VM ID returned by vws_list_vms"
    Add-ReportRow -Kind "Tool" -Name "vws_get_vm_status" -Status "NOT_EXECUTED" -McpHttpStatus "N/A" -BackendHttpStatus "N/A" -Detail "No actual VM ID returned by vws_list_vms"
}

$null = Invoke-ToolCheck -ToolName "vws_scan_discovery" -Arguments @{ max_depth = 5 }

if ($null -ne $realVmId) {
    $null = Invoke-ToolCheck -ToolName "vws_get_installation_status" -Arguments @{ vm_id = $realVmId }
}
else {
    Add-ReportRow -Kind "Tool" -Name "vws_get_installation_status" -Status "NOT_EXECUTED" -McpHttpStatus "N/A" -BackendHttpStatus "N/A" -Detail "No actual VM ID returned by vws_list_vms"
}

$imagesData = Invoke-ToolCheck -ToolName "vws_list_images" -Arguments @{}
$realImageId = $null
if ($null -ne $imagesData -and (Test-HasProp -Obj $imagesData -Name "images") -and @($imagesData.images).Count -gt 0) {
    $firstImg = @($imagesData.images)[0]
    if ((Test-HasProp -Obj $firstImg -Name "id") -and (Test-IsIntLike -Value $firstImg.id)) {
        $realImageId = [int]$firstImg.id
    }
}

if ($null -ne $realImageId) {
    $null = Invoke-ToolCheck -ToolName "vws_get_image" -Arguments @{ image_id = $realImageId }
}
else {
    Add-ReportRow -Kind "Tool" -Name "vws_get_image" -Status "NOT_EXECUTED" -McpHttpStatus "N/A" -BackendHttpStatus "N/A" -Detail "No actual image ID returned by vws_list_images"
}

$null = Invoke-ToolCheck -ToolName "vws_list_audit_logs" -Arguments @{ limit = 10 }
$null = Invoke-ToolCheck -ToolName "vws_get_host_inventory" -Arguments @{}
$null = Invoke-ToolCheck -ToolName "vws_get_readiness" -Arguments @{}

# 2. Execute all 5 resources
Invoke-ResourceCheck -Uri "vws://vms" -SchemaType "vm_list"
if ($null -ne $realVmId) {
    Invoke-ResourceCheck -Uri "vws://vms/$realVmId" -SchemaType "vm_detail"
}
else {
    Add-ReportRow -Kind "Resource" -Name "vws://vms/{vm_id}" -Status "NOT_EXECUTED" -McpHttpStatus "N/A" -BackendHttpStatus "N/A" -Detail "No actual VM ID returned by vws_list_vms"
}
Invoke-ResourceCheck -Uri "vws://system/readiness" -SchemaType "readiness"
Invoke-ResourceCheck -Uri "vws://audit/recent" -SchemaType "audit_list"
Invoke-ResourceCheck -Uri "vws://images" -SchemaType "image_list"

# 3. Execute both prompts (no fallback VM ID)
if ($null -ne $realVmId) {
    Invoke-PromptCheck -PromptName "diagnose-vm-health" -Arguments @{ vm_id = "$realVmId" }
}
else {
    Add-ReportRow -Kind "Prompt" -Name "diagnose-vm-health" -Status "NOT_EXECUTED" -McpHttpStatus "N/A" -BackendHttpStatus "N/A" -Detail "No actual VM ID returned by vws_list_vms"
}
Invoke-PromptCheck -PromptName "summarize-vm-inventory" -Arguments @{}

# 4. Print sanitized report
Write-Host ""
Write-Host "=== VWS MCP Live Read-Only Integration Report ===" -ForegroundColor Cyan
$script:Results | Format-Table -AutoSize Kind, Name, Status, McpHttpStatus, BackendHttpStatus, Detail

$passed = @($script:Results | Where-Object { $_.Status -eq "PASSED" }).Count
$failed = @($script:Results | Where-Object { $_.Status -eq "FAILED" }).Count
$skipped = @($script:Results | Where-Object { $_.Status -eq "NOT_EXECUTED" }).Count
Write-Host ("Summary: {0} passed, {1} failed, {2} not executed (Total: {3})" -f $passed, $failed, $skipped, $script:Results.Count)
Write-Host "Note: MCP Streamable HTTP does not expose the underlying FastAPI backend HTTP status code on successful calls; backend status is reported only when explicitly observable in sanitized VWSClientError responses."
