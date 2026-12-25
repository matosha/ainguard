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
$programs = @(foreach ($app in $apps) {
  @{name=[string]$app.DisplayName;version=[string]$app.DisplayVersion;publisher=[string]$app.Publisher;source='registry'}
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
      if ($match) { $origin = 'non_os'; $package = [string]$match.DisplayName }
    }
    @{process=[string]$proc.ProcessName;tcp_port=[int]$socket.LocalPort;origin=$origin;package=$package}
  })
} catch { $partial = $true }
if ($programs.Count -gt 1000 -or $listeners.Count -gt 256) { $partial = $true }
@{programs=@($programs | Select-Object -First 1000);listeners=@($listeners | Select-Object -First 256);partial=$partial} | ConvertTo-Json -Depth 4 -Compress
