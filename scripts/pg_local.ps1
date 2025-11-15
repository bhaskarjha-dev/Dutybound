param(
    [Parameter(Position = 0)]
    [ValidateSet("start", "stop", "status", "psql")]
    [string]$Action = "status",
    [int]$Port = 55432,
    [string]$DataDir = ".pgdata"
)

$ErrorActionPreference = "Stop"
$PgBin = "C:\Program Files\PostgreSQL\18\bin"
$InitDb = Join-Path $PgBin "initdb.exe"
$PgCtl = Join-Path $PgBin "pg_ctl.exe"
$Psql = Join-Path $PgBin "psql.exe"
$LogFile = Join-Path $DataDir "postgres.log"

switch ($Action) {
    "start" {
        if (-not (Test-Path (Join-Path $DataDir "PG_VERSION"))) {
            New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
            & $InitDb -D $DataDir -U dutybound -A trust --encoding=UTF8 --locale=C | Out-Host
            Add-Content -Path (Join-Path $DataDir "postgresql.conf") -Value "`nport = $Port`nlisten_addresses = '127.0.0.1'`n"
        }
        $running = & $PgCtl -D $DataDir status 2>&1
        if ($LASTEXITCODE -ne 0) {
            Start-Process -FilePath $PgCtl -ArgumentList @("-D", $DataDir, "-l", $LogFile, "-o", "-p $Port", "start") -Wait -WindowStyle Hidden -RedirectStandardOutput (Join-Path $DataDir "pgctl.out.log") -RedirectStandardError (Join-Path $DataDir "pgctl.err.log")
        }
        & $Psql -h 127.0.0.1 -p $Port -U dutybound -d postgres -c "SELECT 1 FROM pg_roles WHERE rolname='dutybound_app'" -tA | ForEach-Object {
            if (-not $_.Trim()) {
                & $Psql -h 127.0.0.1 -p $Port -U dutybound -d postgres -c "CREATE ROLE dutybound_app LOGIN PASSWORD 'dutybound_app' NOSUPERUSER NOCREATEDB NOCREATEROLE;" | Out-Host
            }
        }
        foreach ($db in @("dutybound", "dutybound_test")) {
            $exists = (& $Psql -h 127.0.0.1 -p $Port -U dutybound -d postgres -c "SELECT 1 FROM pg_database WHERE datname='$db'" -tA).Trim()
            if (-not $exists) {
                & $Psql -h 127.0.0.1 -p $Port -U dutybound -d postgres -c "CREATE DATABASE $db OWNER dutybound;" | Out-Host
            }
            & $Psql -h 127.0.0.1 -p $Port -U dutybound -d $db -c "GRANT ALL ON SCHEMA public TO dutybound_app; ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO dutybound_app; ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO dutybound_app;" | Out-Host
        }
        Write-Output "PostgreSQL 18 ready on 127.0.0.1:$Port (dbs: dutybound, dutybound_test)"
    }
    "stop" {
        if (Test-Path (Join-Path $DataDir "PG_VERSION")) {
            & $PgCtl -D $DataDir stop -m fast | Out-Host
        }
    }
    "status" {
        if (Test-Path (Join-Path $DataDir "PG_VERSION")) {
            & $PgCtl -D $DataDir status
        } else {
            Write-Output "Cluster not initialized at $DataDir"
        }
    }
    "psql" {
        & $Psql -h 127.0.0.1 -p $Port -U dutybound -d dutybound
    }
}
