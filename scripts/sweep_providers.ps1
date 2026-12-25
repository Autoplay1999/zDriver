param(
    [string]$ExePath = "out\bin\x64\Release\KduSweep.exe",
    [string]$StateDir = "out\provider_sweep",
    [int]$StartId = 0,
    [int]$EndId = 68,
    [int]$TimeoutSeconds = 30
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Run this script from an elevated (Administrator) PowerShell."
    exit 2
}

$exeFull = (Resolve-Path $ExePath).Path
$logsDir = Join-Path $StateDir "logs"
$stateFile = Join-Path $StateDir "results.csv"
New-Item -ItemType Directory -Force -Path $StateDir, $logsDir | Out-Null

# Load existing state
$results = @{}
if (Test-Path $stateFile) {
    Import-Csv $stateFile | ForEach-Object {
        $id = [int]$_.ProviderId
        $status = $_.Status
        # Any entry left IN_PROGRESS means the previous run crashed/BSOD'd or was killed on that provider.
        if ($status -eq "IN_PROGRESS") {
            $status = "CRASHED"
            Write-Host "[RESUME] Provider $id was IN_PROGRESS -> marking CRASHED and skipping" -ForegroundColor Yellow
        }
        $results[$id] = [pscustomobject]@{
            ProviderId = $id
            Status     = $status
            ExitCode   = $_.ExitCode
            Seconds    = $_.Seconds
            Note       = $_.Note
            Timestamp  = $_.Timestamp
        }
    }
}

function Save-State {
    param($Map, $Path)
    $rows = @($Map.Keys | Sort-Object | ForEach-Object { $Map[$_] })
    if ($rows.Count -eq 0) {
        return
    }
    $csv = $rows | ConvertTo-Csv -NoTypeInformation
    $tmp = "$Path.tmp"
    $fs = [System.IO.File]::Open($tmp, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
    $sw = New-Object System.IO.StreamWriter($fs, [System.Text.Encoding]::UTF8)
    foreach ($line in $csv) {
        $sw.WriteLine($line)
    }
    $sw.Flush()
    $fs.Flush($true)
    $sw.Dispose()
    $fs.Dispose()
    Move-Item -Force $tmp $Path
}

Save-State -Map $results -Path $stateFile

for ($id = $StartId; $id -le $EndId; $id++) {
    if ($results.ContainsKey($id)) {
        Write-Host "[SKIP] Provider $id ($($results[$id].Status))" -ForegroundColor DarkGray
        continue
    }

    $logPath = Join-Path $logsDir "provider_$id.log"
    $errPath = Join-Path $logsDir "provider_$id.err.log"
    $now = (Get-Date).ToString("o")

    # Checkpoint BEFORE running the provider so a BSOD leaves IN_PROGRESS on disk.
    $results[$id] = [pscustomobject]@{
        ProviderId = $id
        Status     = "IN_PROGRESS"
        ExitCode   = ""
        Seconds    = ""
        Note       = "started"
        Timestamp  = $now
    }
    Save-State -Map $results -Path $stateFile

    Write-Host "[RUN]  Provider $id ..." -NoNewline
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = Start-Process -FilePath $exeFull -ArgumentList "$id" -NoNewWindow -PassThru `
        -RedirectStandardOutput $logPath -RedirectStandardError $errPath

    $exited = $proc.WaitForExit($TimeoutSeconds * 1000)
    $sw.Stop()
    $elapsed = [math]::Round($sw.Elapsed.TotalSeconds, 2)

    $status = "FAIL"
    $exitCode = ""
    $note = ""

    if (-not $exited) {
        try { $proc.Kill() } catch {}
        try { $proc.WaitForExit(2000) | Out-Null } catch {}
        $status = "TIMEOUT"
        $exitCode = "timeout"
        $note = "exceeded ${TimeoutSeconds}s"
    } else {
        # Parameterless WaitForExit guarantees stdout/stderr flush and ExitCode population on .NET Framework.
        $proc.WaitForExit()
        $exitCode = $proc.ExitCode
        if ($exitCode -eq 0) {
            $status = "PASS"
        } elseif ($exitCode -eq 1) {
            $status = "FAIL"
        } else {
            $status = "CRASHED"
            $note = "exit=0x$('{0:X8}' -f ($exitCode -band 0xFFFFFFFF))"
        }
    }

    if (Test-Path $logPath) {
        $provLine = Select-String -Path $logPath -Pattern 'Provider:\s*"([^"]+)"' | Select-Object -First 1
        if ($provLine) {
            $provName = $provLine.Matches[0].Groups[1].Value
            $note = if ($note) { "$provName | $note" } else { $provName }
        }
    }

    $results[$id] = [pscustomobject]@{
        ProviderId = $id
        Status     = $status
        ExitCode   = $exitCode
        Seconds    = $elapsed
        Note       = $note
        Timestamp  = (Get-Date).ToString("o")
    }
    Save-State -Map $results -Path $stateFile

    $color = switch ($status) {
        "PASS" { "Green" }
        "FAIL" { "DarkYellow" }
        default { "Red" }
    }
    Write-Host " $status (${elapsed}s) $note" -ForegroundColor $color
}

Write-Host ""
Write-Host "=== Summary ($stateFile) ===" -ForegroundColor Cyan
$results.Values | Group-Object Status | Sort-Object Name | ForEach-Object {
    Write-Host ("  {0,-10} : {1}" -f $_.Name, $_.Count)
}
Write-Host ""
Write-Host "PASS providers:" -ForegroundColor Green
$results.Values | Where-Object { $_.Status -eq "PASS" } | Sort-Object ProviderId | ForEach-Object {
    Write-Host ("  #{0,-3} {1}" -f $_.ProviderId, $_.Note)
}
