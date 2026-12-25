<#
.SYNOPSIS
    Скачивает официальные open-source релизы WinDirStat (portable x64) и hollows_hunter (x64)
    с GitHub Releases в папку tools\ рядом с DiskTriage.exe с проверкой SHA-256 и цифровой подписи.
#>
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$headers = @{ 'User-Agent' = 'DiskTriage-Tools-Downloader' }

function Test-AssetDigest {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)]$Asset
    )

    $actualHash = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "  SHA-256 ($($Asset.name)): $actualHash" -ForegroundColor DarkGray

    $digestProp = $Asset.PSObject.Properties['digest']
    if ($digestProp -and $digestProp.Value) {
        $rawDigest = [string]$digestProp.Value
        if ($rawDigest -match '^sha256:([0-9a-fA-F]{64})$') {
            $expectedHash = $Matches[1].ToLowerInvariant()
            if ($actualHash -ne $expectedHash) {
                throw "Несовпадение SHA-256 для $($Asset.name)! Ожидалось: $expectedHash, получено: $actualHash"
            }
            Write-Host "  Проверка digest GitHub API: OK (SHA-256 совпал)" -ForegroundColor Green
        } else {
            Write-Host "  Формат digest GitHub API не sha256 ($rawDigest) — сверка пропущена." -ForegroundColor DarkGray
        }
    } else {
        Write-Host "  GitHub API не вернул поле digest для этого ассета — SHA-256 выведен для ручной проверки." -ForegroundColor DarkGray
    }
}

function Show-ExeVerification {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath
    )

    $hash = (Get-FileHash -Path $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "  Итоговый SHA-256: $hash" -ForegroundColor Gray

    try {
        $sig = Get-AuthenticodeSignature -FilePath $ExePath
        if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate) {
            Write-Host "  Цифровая подпись: Valid ($($sig.SignerCertificate.Subject))" -ForegroundColor Green
        } else {
            Write-Host "  [ВНИМАНИЕ] Цифровая подпись отсутствует или не доверена (статус: $($sig.Status)). Проверьте SHA-256 вручную." -ForegroundColor Yellow
        }
    } catch {
        Write-Host "  [ВНИМАНИЕ] Не удалось проверить цифровую подпись: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Write-Host "Папка назначения: $toolsDir" -ForegroundColor Cyan

# 1. WinDirStat (portable x64)
try {
    Write-Host "`n[1/2] Поиск последнего релиза windirstat/windirstat..." -ForegroundColor Yellow
    $wdsRel = Invoke-RestMethod -Uri 'https://api.github.com/repos/windirstat/windirstat/releases/latest' -Headers $headers
    $wdsAsset = $wdsRel.assets | Where-Object { $_.name -match 'x64.*\.zip$' -or $_.name -match 'WinDirStat.*\.zip$' } | Select-Object -First 1
    if ($wdsAsset) {
        $zipPath = Join-Path $env:TEMP $wdsAsset.name
        $extractDir = Join-Path $env:TEMP 'wds_extract'
        if (Test-Path $extractDir) { Remove-Item $extractDir -Recurse -Force }

        try {
            Write-Host "Скачивание $($wdsAsset.name)..."
            Invoke-WebRequest -Uri $wdsAsset.browser_download_url -OutFile $zipPath -Headers $headers -UseBasicParsing
            Test-AssetDigest -FilePath $zipPath -Asset $wdsAsset

            Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

            $allExes = Get-ChildItem -Path $extractDir -Filter '*WinDirStat*.exe' -Recurse
            $exe = $allExes | Where-Object { $_.FullName -match '\\x64\\' -or $_.Name -match 'x64' } | Select-Object -First 1
            if (-not $exe) {
                $exe = $allExes | Where-Object { $_.FullName -notmatch '\\arm64\\' -and $_.FullName -notmatch '\\x86\\' } | Select-Object -First 1
            }
            if (-not $exe) {
                $exe = $allExes | Select-Object -First 1
            }
            if ($exe) {
                $dstExe = Join-Path $toolsDir 'WinDirStat-portable.exe'
                Copy-Item -Path $exe.FullName -Destination $dstExe -Force
                Write-Host "Установлен: tools\WinDirStat-portable.exe ($($wdsRel.tag_name))" -ForegroundColor Green
                Show-ExeVerification -ExePath $dstExe
            }
        } finally {
            Remove-Item $zipPath -Force -ErrorAction SilentlyContinue
            Remove-Item $extractDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else {
        Write-Warning "Подходящий ZIP-архив WinDirStat не найден в релизе $($wdsRel.tag_name)."
    }
} catch {
    Write-Warning "Не удалось скачать WinDirStat: $($_.Exception.Message)"
}

# 2. hollows_hunter (x64)
try {
    Write-Host "`n[2/2] Поиск последнего релиза hasherezade/hollows_hunter..." -ForegroundColor Yellow
    $hhRel = Invoke-RestMethod -Uri 'https://api.github.com/repos/hasherezade/hollows_hunter/releases/latest' -Headers $headers
    $hhAsset = $hhRel.assets | Where-Object { $_.name -match '64\.exe$' -or $_.name -match '64\.zip$' } | Select-Object -First 1
    if ($hhAsset) {
        $tmpPath = Join-Path $env:TEMP $hhAsset.name
        $extractDir = Join-Path $env:TEMP 'hh_extract'
        try {
            Write-Host "Скачивание $($hhAsset.name)..."
            Invoke-WebRequest -Uri $hhAsset.browser_download_url -OutFile $tmpPath -Headers $headers -UseBasicParsing
            Test-AssetDigest -FilePath $tmpPath -Asset $hhAsset

            $dstExe = Join-Path $toolsDir 'hollows_hunter.exe'
            if ($hhAsset.name -like '*.zip') {
                if (Test-Path $extractDir) { Remove-Item $extractDir -Recurse -Force }
                Expand-Archive -Path $tmpPath -DestinationPath $extractDir -Force
                $exe = Get-ChildItem -Path $extractDir -Filter '*.exe' -Recurse | Select-Object -First 1
                if ($exe) {
                    Copy-Item -Path $exe.FullName -Destination $dstExe -Force
                }
            } else {
                Copy-Item -Path $tmpPath -Destination $dstExe -Force
            }
            if (Test-Path $dstExe) {
                Write-Host "Установлен: tools\hollows_hunter.exe ($($hhRel.tag_name))" -ForegroundColor Green
                Show-ExeVerification -ExePath $dstExe
            }
        } finally {
            Remove-Item $tmpPath -Force -ErrorAction SilentlyContinue
            Remove-Item $extractDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else {
        Write-Warning "Подходящий файл hollows_hunter x64 не найден в релизе $($hhRel.tag_name)."
    }
} catch {
    Write-Warning "Не удалось скачать hollows_hunter: $($_.Exception.Message)"
}

Write-Host "`nГотово! Перезапустите DiskTriage.exe — кнопки в интерфейсе активируются автоматически." -ForegroundColor Cyan
