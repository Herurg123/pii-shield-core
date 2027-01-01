param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$Commit,
    [string]$State,
    [switch]$Measure
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$diagnostics = Join-Path $Source 'diagnostics/q01b'
$diagnosticScript = if ($Measure) { 'measure_windows_acl.py' } else { 'check_windows_new_txt.py' }
$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($State) {
    $result = Join-Path $State 'result.json'
    if ($isAdmin) {
        '{"status":"BLOCKED","reason":"active administrator"}' | Set-Content -LiteralPath $result -Encoding UTF8
        exit 2
    }
    $python = Join-Path $Source '../q01b-runtime/venv/Scripts/python.exe'
    $test = Join-Path $diagnostics $diagnosticScript
    & $python -I -B $test --source $Source --commit $Commit --scratch $State |
        Set-Content -LiteralPath $result -Encoding UTF8
    exit $LASTEXITCODE
}

if (-not $isAdmin) { throw 'BLOCKED: пользователь подготовки Windows runner недоступен' }

$runtime = Join-Path $env:RUNNER_TEMP 'q01b-runtime'
$stateDir = Join-Path $env:RUNNER_TEMP 'q01b-state'
$archive = Join-Path $runtime 'cpython.tar.gz'
New-Item -ItemType Directory -Path $runtime, $stateDir | Out-Null
$account = 'q01b-' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
$created = $false
try {
    $uri = 'https://github.com/astral-sh/python-build-standalone/releases/download/20261026/cpython-3.12.16%2B20261026-x86_64-pc-windows-msvc-install_only.tar.gz'
    Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $archive
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine '590dfcbe3a34c07301e6332e13e2188b98655cd072b08afa45a7998dc4c22bc5') {
        throw 'BLOCKED: SHA-256 дистрибутива Python не совпал'
    }
    tar.exe -xf $archive -C $runtime
    if ($LASTEXITCODE) { throw 'BLOCKED: не удалось распаковать Python' }
    $bootstrap = Join-Path $runtime 'python/python.exe'
    & $bootstrap -I -B -c "import platform, struct, sys; sys.exit(not (sys.implementation.name == 'cpython' and sys.version_info[:3] == (3, 12, 16) and struct.calcsize('P') == 8 and platform.machine().lower() in {'amd64', 'x86_64'}))"
    if ($LASTEXITCODE) { throw 'BLOCKED: нужен CPython 3.12.16 x64' }
    $venv = Join-Path $runtime 'venv'
    & $bootstrap -I -B -m venv $venv
    if ($LASTEXITCODE) { throw 'BLOCKED: не удалось создать venv' }
    $lock = Join-Path $Source 'requirements/windows-cp312-x64.txt'
    if ((Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash -ine '29c5c91a0e68e3e46251e6d80d7e9ff953e0b94349f4aee6d8db1afd2161a41f') {
        throw 'BLOCKED: SHA-256 Windows lock не совпал'
    }
    $python = Join-Path $venv 'Scripts/python.exe'
    & $python -I -B -m pip --isolated --disable-pip-version-check --no-cache-dir install --index-url https://pypi.org/simple --require-hashes --only-binary=:all: -r $lock
    if ($LASTEXITCODE) { throw 'BLOCKED: не установлен закреплённый Windows lock' }

    $password = ConvertTo-SecureString ('Q7!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $user = New-LocalUser -Name $account -Password $password -Description 'Одноразовый пользователь диагностики NTFS'
    $created = $true
    $sid = $user.SID.Value
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    if (-not (Get-LocalGroupMember -SID $users | Where-Object { $_.SID.Value -eq $sid })) {
        Add-LocalGroupMember -SID $users -Member $user
    }
    foreach ($path in @($Source, $runtime)) {
        icacls.exe $path /grant "*${sid}:(OI)(CI)(RX)" | Out-Null
        if ($LASTEXITCODE) { throw 'BLOCKED: обычный пользователь не получил чтение снимка и Python' }
    }
    icacls.exe $stateDir /grant "*${sid}:(OI)(CI)(M)" | Out-Null
    if ($LASTEXITCODE) { throw 'BLOCKED: обычный пользователь не получил временный каталог' }

    $credential = [PSCredential]::new("$env:COMPUTERNAME\$account", $password)
    $worker = Join-Path $diagnostics 'run_windows.ps1'
    $tree = git -C $Source rev-parse --verify 'HEAD^{tree}'
    if ($LASTEXITCODE -or $tree -cnotmatch '^[a-f0-9]{64}$') {
        throw 'BLOCKED: дерево checkout не подтверждено'
    }
    $parameters = "-NoLogo -NoProfile -NonInteractive -File `"$worker`" -Source `"$Source`" -Commit $Commit -State `"$stateDir`""
    if ($Measure) { $parameters += ' -Measure' }
    $process = Start-Process -FilePath (Join-Path $PSHOME 'pwsh.exe') -ArgumentList $parameters -Credential $credential -WorkingDirectory $Source -LoadUserProfile -Wait -PassThru
    $result = Join-Path $stateDir 'result.json'
    if (-not (Test-Path -LiteralPath $result -PathType Leaf)) { throw 'BLOCKED: процесс обычного пользователя не вернул результат' }
    if (-not $Measure) {
        $payload = Get-Content -LiteralPath $result -Raw
        Write-Output $payload
    }
    $test = Join-Path $diagnostics $diagnosticScript
    & $python -I -B $test --validate-report $result --commit $Commit --tree $tree --worker-exit $process.ExitCode
    if ($Measure) {
        if ($LASTEXITCODE -ne 0) { throw 'BLOCKED: измерение Q01b не подтверждено' }
        Write-Output 'Q01B_TXT_MEASUREMENT_COMPLETE'
        return
    }
    if ($LASTEXITCODE -eq 1) { throw 'FAIL: сценарий Q01b не прошёл' }
    if ($LASTEXITCODE -ne 0) {
        throw 'BLOCKED: контекст или результаты Q01b не подтверждены'
    }
    Write-Output 'Q01B_TXT_NEW_FILE_PASS'
} catch {
    if ($_.Exception.Message -match '^(BLOCKED|FAIL):') { throw }
    if ($Measure) { throw 'BLOCKED: не удалось подготовить среду измерения' }
    throw "BLOCKED: не удалось подготовить среду или прочитать результат. $($_.Exception.Message)"
} finally {
    if ($created) { Remove-LocalUser -Name $account }
}
