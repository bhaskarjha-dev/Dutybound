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

switch ($Task) {
    "setup" {
        uv sync
    }
    "migrate" {
        & $Py -m dutybound.cli migrate
    }
    "seed" {
        & $Py -m dutybound.cli seed
    }
    "data" {
        & $Py -m dutybound.data.seed
    }
    "test" {
        & $Py -m pytest tests/
    }
    "check" {
        .\.venv\Scripts\ruff.exe check src tests evals mcp_audit infra
        .\.venv\Scripts\ruff.exe format --check src tests evals mcp_audit infra
        .\.venv\Scripts\pyrefly.exe check
        & $Py -m dutybound.cli check-hygiene
        & $Py -m pytest tests/
    }
    "demo" {
        & $Py -m dutybound.cli demo
    }
    "eval" {
        & $Py -m evals.runner --suite $Suite --live $Live --epochs $Epochs
    }
    "evidence" {
        & $Py -m dutybound.evidence
    }
    default {
        throw "Unknown task: $Task"
    }
}
