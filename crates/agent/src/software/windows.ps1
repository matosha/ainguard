# Read only. HKCU belongs to the identity running the agent, not every user.
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$ProgressPreference = 'SilentlyContinue'
$partial = $false
$paths = @(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$apps = @(Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue | Where-Object DisplayName)
# Do not export process paths. Only machine-wide installation directories
# under known roots are eligible for optional path reporting.
$running = @()
$services = @()
$scheduled = @()
try {
  $running = @(Get-Process | ForEach-Object { if ($_.Path) { $_.Path } })
  $services = @(Get-CimInstance Win32_Service -Property PathName,StartMode -ErrorAction Stop)
  $scheduled = @(Get-ScheduledTask -ErrorAction Stop | Where-Object State -ne Disabled | ForEach-Object { $_.Actions.Execute } | Where-Object { $_ })
} catch { $partial = $true }
$programs = @(foreach ($app in $apps) {
  $signals = @()
  if ($app.InstallLocation -and $app.InstallLocation.Length -gt 3) {
    $root = $app.InstallLocation.TrimEnd('\') + '\'
    $signals += 'tracked'
    if ($running | Where-Object { $_.StartsWith($root,[StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1) { $signals += 'running' }
    if ($scheduled | Where-Object { $_.TrimStart([char]34).StartsWith($root,[StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1) { $signals += 'scheduled' }
    foreach ($svc in $services) {
      if ($svc.PathName -and $svc.PathName.TrimStart([char]34).StartsWith($root,[StringComparison]::OrdinalIgnoreCase)) {
        if ($svc.StartMode -eq 'Disabled') { $signals += 'service_disabled' }
        elseif ($svc.StartMode -eq 'Auto') { $signals += 'service_enabled' }
      }
    }
  }
  $item = @{name=[string]$app.DisplayName;version=[string]$app.DisplayVersion;publisher=[string]$app.Publisher;source='registry';signals=$signals}
  $location = ([string]$app.InstallLocation).Trim().Trim([char]34).TrimEnd('\')
  if ($location -match '^[A-Za-z]:\\(Program Files( \(x86\))?|ProgramData|Windows)\\' -and
      $location -notmatch '(\.\.|[/%])' -and $location.Length -le 256) {
    $item.install_path = $location
  }
  $item
})
if (!$programs.Count) {
  $partial = $true
  $programs = @(Get-Package -ProviderName Programs,msi -ErrorAction SilentlyContinue | ForEach-Object {
    @{name=[string]$_.Name;version=[string]$_.Version;publisher='';source='Get-Package'}
  })
}
$listeners = @()
try {
  $sockets = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Sort-Object OwningProcess,LocalPort -Unique)
  $listeners = @(foreach ($socket in $sockets) {
    $proc = Get-Process -Id $socket.OwningProcess -ErrorAction SilentlyContinue
    if (!$proc) { $partial = $true; continue }
    $origin = 'unknown'
    $package = $null
    if ($proc.Path) {
      $match = $apps | Where-Object {
        $_.InstallLocation -and $_.InstallLocation.Length -gt 3 -and
        $proc.Path.StartsWith($_.InstallLocation.TrimEnd('\') + '\',[StringComparison]::OrdinalIgnoreCase)
      } | Sort-Object { $_.InstallLocation.Length } -Descending | Select-Object -First 1
      if ($match) {
        $origin = 'non_os'; $package = [string]$match.DisplayName
        foreach ($program in $programs) { if ($program.name -eq $package) { $program.signals += 'tcp' } }
      }
    }
    @{process=[string]$proc.ProcessName;tcp_port=[int]$socket.LocalPort;origin=$origin;package=$package}
  })
} catch { $partial = $true }
if ($programs.Count -gt 1000 -or $listeners.Count -gt 256) { $partial = $true }
@{programs=@($programs | Select-Object -First 1000);listeners=@($listeners | Select-Object -First 256);partial=$partial} | ConvertTo-Json -Depth 4 -Compress
