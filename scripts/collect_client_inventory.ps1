<#
.SYNOPSIS
    NetSeat Map — Windows Client 硬體資產與硬碟 S.M.A.R.T. 健康度自動採集回報腳本
.DESCRIPTION
    透過 Windows 原生 CIM / Storage Cmdlets 收集：
      - 主機名稱、廠牌、型號、BIOS 序號、作業系統
      - CPU 型號與核心數、記憶體總量 (GB)
      - 硬碟型號、容量、類型 (NVMe SSD / SATA SSD / HDD)
      - 硬碟健康度 (HealthStatus / Wear 剩餘壽命 % / 溫度 °C / 讀寫錯誤數 / 通電時數)
      - 主要網卡 MAC / IP（供 NetSeat Map 自動比對所屬座位）
    可透過 Active Directory GPO 排程工作 (Scheduled Task) 派送至全網域電腦每日執行一次。
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\collect_client_inventory.ps1 -ServerUrl "http://10.0.100.20:8006"
#>

param(
    [Parameter(Mandatory = $false)]
    [string]$ServerUrl = "http://localhost:8006"
)

$ErrorActionPreference = "SilentlyContinue"

# 1. 基本主機與硬體規格
$cs   = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$os   = Get-CimInstance Win32_OperatingSystem
$cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramGb = [math]::Round(($cs.TotalPhysicalMemory / 1GB))

# 2. 取得作用中有線網卡 MAC 與 IP
$nic = Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | Sort-Object LinkSpeed -Descending | Select-Object -First 1
$mac = if ($nic) { ($nic.MacAddress -replace '-', ':').ToLower() } else { $null }
$ip  = if ($nic) {
    (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | Select-Object -First 1).IPAddress
} else { $null }

# 3. 收集所有實體硬碟容量與健康度（Windows 10/11 原生 Storage Reliability Counter）
$disks = Get-PhysicalDisk
$storageParts = @()
$worstStatus  = "healthy"
$minHealthPct = 100
$maxTempC     = 35
$totalErrors  = 0
$maxHours     = 0
$primaryDiskModel = "Unknown Disk"
$primaryDiskType  = "SSD"
$details = @()

foreach ($d in $disks) {
    $sizeGb = [math]::Round($d.Size / 1GB)
    $mType  = if ($d.BusType -eq 'NVMe') { 'NVMe SSD' } elseif ($d.MediaType -eq 'SSD') { 'SATA SSD' } elseif ($d.MediaType -eq 'HDD') { 'HDD' } else { 'Disk' }
    $storageParts += "${sizeGb}GB $mType"
    if ($primaryDiskModel -eq "Unknown Disk") {
        $primaryDiskModel = "$($d.FriendlyName) (${sizeGb}GB)"
        $primaryDiskType  = $mType
    }

    $rc = $d | Get-StorageReliabilityCounter
    $wear = if ($rc -and $null -ne $rc.Wear) { [int]$rc.Wear } else { 0 }
    $healthPct = [math]::Max(0, [math]::Min(100, 100 - $wear))
    $temp = if ($rc -and $rc.Temperature -gt 0) { [int]$rc.Temperature } else { 36 }
    $errs = 0
    if ($rc) {
        $errs += [int]$rc.ReadErrorsUncorrected + [int]$rc.WriteErrorsUncorrected
        if ($rc.PowerOnHours -gt $maxHours) { $maxHours = [int]$rc.PowerOnHours }
    }

    if ($healthPct -lt $minHealthPct) { $minHealthPct = $healthPct }
    if ($temp -gt $maxTempC) { $maxTempC = $temp }
    $totalErrors += $errs

    $hStr = [string]$d.HealthStatus
    if ($hStr -eq 'Unhealthy' -or $healthPct -le 20 -or $errs -ge 10) {
        $worstStatus = "critical"
        $details += "$($d.FriendlyName): Health=$hStr, 剩餘壽命=${healthPct}%, 溫度=${temp}C, 錯誤=${errs}"
    } elseif ($hStr -eq 'Warning' -or $healthPct -le 50 -or $temp -ge 55 -or $errs -gt 0) {
        if ($worstStatus -ne "critical") { $worstStatus = "warning" }
        $details += "$($d.FriendlyName): Health=$hStr, 剩餘壽命=${healthPct}%, 溫度=${temp}C, 錯誤=${errs}"
    }
}

$detailText = if ($details.Count -gt 0) { $details -join "; " } else { "Windows Storage SMART 狀態正常 (Healthy)" }

# 4. 組合 JSON 並回報至 NetSeat Map API
$payload = @{
    hostname            = $env:COMPUTERNAME
    mac_address         = $mac
    ip_address          = $ip
    manufacturer        = $cs.Manufacturer
    model               = $cs.Model
    serial_number       = $bios.SerialNumber
    os_name             = "$($os.Caption) ($($os.Version))"
    cpu_model           = $cpu.Name.Trim()
    cpu_cores           = [int]$cpu.NumberOfCores
    ram_gb              = [int]$ramGb
    storage_summary     = ($storageParts -join " + ")
    disk_model          = $primaryDiskModel
    disk_type           = $primaryDiskType
    disk_health_status  = $worstStatus
    disk_health_pct     = $minHealthPct
    disk_temp_c         = $maxTempC
    disk_bad_sectors    = $totalErrors
    disk_power_on_hours = $maxHours
    disk_detail         = $detailText
    report_source       = "powershell_gpo"
} | ConvertTo-Json -Depth 4

$uri = "$($ServerUrl.TrimEnd('/'))/api/clients/report"
try {
    $resp = Invoke-RestMethod -Uri $uri -Method Post -Body ([System.Text.Encoding]::UTF8.GetBytes($payload)) -ContentType "application/json; charset=utf-8" -TimeoutSec 15
    Write-Output "[OK] Reported $($env:COMPUTERNAME) (Disk: $worstStatus, ${minHealthPct}%) -> $uri"
} catch {
    Write-Warning "[ERROR] Failed to report to ${uri}: $_"
    exit 1
}
