param(
    [Parameter(Position = 0)]
    [string]$Task = "check",
    [string]$Suite = "tasks",
    [int]$Live = 0,
    [int]$Epochs = 1
)

$ErrorActionPreference = "Stop"
$env:PYTHONUNBUFFERED = "1"
$Py = ".\.venv\Scripts\python.exe"

function Invoke-Checked {
    param([scriptblock]$Cmd)
    & $Cmd
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

switch ($Task) {
    "setup" {
        Invoke-Checked { uv sync }
    }
    "migrate" {
        Invoke-Checked { & $Py -m dutybound.cli migrate }
    }
    "seed" {
        Invoke-Checked { & $Py -m dutybound.cli seed }
    }
    "data" {
        Invoke-Checked { & $Py -m dutybound.data.seed }
    }
    "test" {
        Invoke-Checked { & $Py -m pytest tests/ }
    }
    "check" {
        Invoke-Checked { .\.venv\Scripts\ruff.exe check src tests evals mcp_audit infra }
        Invoke-Checked { .\.venv\Scripts\ruff.exe format --check src tests evals mcp_audit infra }
        Invoke-Checked { .\.venv\Scripts\pyrefly.exe check }
        Invoke-Checked { & $Py -m dutybound.cli check-hygiene }
        Invoke-Checked { & $Py -m pytest tests/ }
    }
    "demo" {
        Invoke-Checked { & $Py -m dutybound.cli demo }
    }
    "eval" {
        Invoke-Checked { & $Py -m evals.runner --suite $Suite --live $Live --epochs $Epochs }
    }
    "evidence" {
        Invoke-Checked { & $Py -m dutybound.evidence }
    }
    default {
        throw "Unknown task: $Task"
    }
}
