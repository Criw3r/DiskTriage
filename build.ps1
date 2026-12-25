param(
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'

$rootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcDir = Join-Path $rootDir 'src'
$testsDir = Join-Path $rootDir 'tests'
$distDir = Join-Path $rootDir 'dist'
$outExe = Join-Path $distDir 'DiskTriage.exe'
$manifest = Join-Path $srcDir 'app.manifest'

$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) {
    throw "Не найден системный компилятор C#: $csc"
}

if (-not (Test-Path $distDir)) {
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
}

$sourceFiles = @(
    (Get-ChildItem -Path $srcDir -Filter '*.cs' -Recurse | Sort-Object FullName | ForEach-Object { $_.FullName })
    (Join-Path $testsDir 'SelfTests.cs')
)

foreach ($f in $sourceFiles) {
    if (-not (Test-Path $f)) {
        throw "Отсутствует исходный файл: $f"
    }
}

$cscArgs = @(
    '/nologo',
    '/target:winexe',
    '/optimize+',
    '/platform:anycpu',
    '/warn:4',
    '/codepage:65001',
    '/utf8output',
    "/win32manifest:$manifest",
    "/out:$outExe",
    '/r:System.dll',
    '/r:System.Core.dll',
    '/r:System.Drawing.dll',
    '/r:System.Windows.Forms.dll',
    '/r:System.Management.dll',
    '/r:System.ServiceProcess.dll',
    '/r:System.Xml.dll'
) + $sourceFiles

Write-Host "=== Сборка DiskTriage.exe (csc.exe / C# 5 / .NET 4.8) ===" -ForegroundColor Cyan
$compileOutput = & $csc @cscArgs 2>&1
$compileExit = $LASTEXITCODE

if ($compileOutput) {
    foreach ($line in $compileOutput) {
        Write-Host $line
    }
}

if ($compileExit -ne 0) {
    throw "Ошибка компиляции (код $compileExit)"
}

$fileInfo = Get-Item $outExe
Write-Host ("Сборка успешна: {0} ({1:N1} КБ)" -f $fileInfo.FullName, ($fileInfo.Length / 1KB)) -ForegroundColor Green

if (-not $SkipTests) {
    Write-Host "`n=== Запуск изолированных автотестов (--self-test) ===" -ForegroundColor Cyan
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $outExe
    $psi.Arguments = '--self-test'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()

    if ($stdout) { Write-Host $stdout }
    if ($stderr) { Write-Host $stderr -ForegroundColor Yellow }

    if ($proc.ExitCode -ne 0) {
        throw "Автотесты завершились с ошибкой (код $($proc.ExitCode))"
    }
    Write-Host "=== Все автотесты успешно пройдены ===" -ForegroundColor Green
}
