# SYGNX_AGENT_SCRIPT - Agent Sygnx pour Windows (Windows 10/11, Windows Server 2016+ ; PowerShell 5.1 ou 7)
#
# Installation (PowerShell en administrateur) :
#   $env:SYGNX_URL='https://<console>'; $env:SYGNX_TOKEN='sgx_...'; irm https://<console>/agent/install.ps1 | iex
# ou, avec le fichier préconfiguré téléchargé depuis la console :
#   powershell -ExecutionPolicy Bypass -File .\sygnx-agent-<nom>.ps1 install
#
# Actions : install | uninstall | status | enroll | once | collect | run
#
# Sécurité :
#  - secret de l'agent chiffré par DPAPI (portée machine) dans C:\ProgramData\Sygnx, dossier limité à SYSTEM et Administrateurs ;
#  - HTTPS obligatoire (TLS 1.2+, certificat vérifié par Windows) ;
#  - seules les actions d'une liste blanche peuvent être demandées par la console (aucune commande arbitraire).

$ErrorActionPreference = 'Stop'
$AgentVersion = '1.4.0'
$Preset = @{ Url = '__SYGNX_URL__'; Token = '__SYGNX_TOKEN__'; AllowHttp = '__SYGNX_ALLOW_HTTP__' }

function Get-Opt([string]$name, [string]$preset) {
  $v = [Environment]::GetEnvironmentVariable($name)
  if ($v) { return $v }
  if ($preset -and -not $preset.StartsWith('__')) { return $preset }
  return ''
}

$SygnxHome = Get-Opt 'SYGNX_HOME' ''
if (-not $SygnxHome) { $SygnxHome = Join-Path $env:ProgramData 'Sygnx' }
$BinDir = Join-Path $env:ProgramFiles 'Sygnx'
$BinPath = Join-Path $BinDir 'sygnx-agent.ps1'
$ConfPath = Join-Path $SygnxHome 'agent.json'
$TaskName = 'Sygnx Agent'

function Write-Log([string]$msg) {
  $line = '{0} sygnx-agent: {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $msg
  Write-Host $line
  try { Add-Content -Path (Join-Path $SygnxHome 'agent.log') -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue } catch { }
}
# throw plutôt que exit : lancé via « irm | iex », exit fermerait la fenêtre PowerShell de l'administrateur.
function Stop-WithError([string]$msg) { Write-Log "ERREUR : $msg"; throw "Sygnx : $msg" }

function Test-Admin {
  $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-Transport([string]$url) {
  # TLS 1.2 minimum (PowerShell 5.1 propose encore TLS 1.0 par défaut).
  $proto = [Net.SecurityProtocolType]::Tls12
  try { $proto = $proto -bor [Net.SecurityProtocolType]::Tls13 } catch { }
  [Net.ServicePointManager]::SecurityProtocol = $proto
  if ($url -like 'https://*') { return }
  if ($url -like 'http://*' -and (Get-Opt 'SYGNX_ALLOW_HTTP' $Preset.AllowHttp) -eq '1') { return }
  Stop-WithError "URL refusée : « $url » (HTTPS obligatoire ; SYGNX_ALLOW_HTTP=1 uniquement pour un test local)."
}

function Protect-Secret([string]$s) {
  Add-Type -AssemblyName System.Security
  $b = [Text.Encoding]::UTF8.GetBytes($s)
  return [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b, $null, 'LocalMachine'))
}
function Unprotect-Secret([string]$s) {
  Add-Type -AssemblyName System.Security
  $b = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($s), $null, 'LocalMachine')
  return [Text.Encoding]::UTF8.GetString($b)
}

function Invoke-Api([string]$url, [string]$path, $body, [string]$auth) {
  $headers = @{}
  if ($auth) { $headers['Authorization'] = "Bearer $auth" }
  $json = $body | ConvertTo-Json -Depth 8 -Compress
  $bytes = [Text.Encoding]::UTF8.GetBytes($json)
  try {
    $r = Invoke-WebRequest -Uri ($url + $path) -Method Post -Body $bytes -ContentType 'application/json; charset=utf-8' -Headers $headers -UseBasicParsing -TimeoutSec 60
    return @{ Status = [int]$r.StatusCode; Body = ($r.Content | ConvertFrom-Json) }
  } catch [System.Net.WebException] {
    $code = 0; $err = $null
    if ($_.Exception.Response) {
      $code = [int]$_.Exception.Response.StatusCode
      # Code d'erreur du serveur (ex. https_obligatoire, jeton_invalide) lu dans le corps de la réponse.
      try { $txt = (New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd(); $err = ($txt | ConvertFrom-Json).error } catch { }
    }
    return @{ Status = $code; Body = $null; Error = $_.Exception.Message; Code = $err }
  } catch {
    $code = 0
    if ($_.Exception.Response) { try { $code = [int]$_.Exception.Response.StatusCode } catch { } }
    return @{ Status = $code; Body = $null; Error = $_.Exception.Message }
  }
}

# ---------------------------------------------------------------- Collecte
$script:PrevNet = $null
function Get-NetBytes {
  $rx = 0; $tx = 0
  foreach ($n in Get-CimInstance Win32_PerfRawData_Tcpip_NetworkInterface -ErrorAction SilentlyContinue) { $rx += [double]$n.BytesReceivedPersec; $tx += [double]$n.BytesSentPersec }
  return @{ Rx = $rx; Tx = $tx; T = [DateTime]::UtcNow }
}

# Température du processeur (°C) : zones thermiques ACPI (WMI, l'agent tourne en SYSTEM), sinon compteurs de
# performance « Thermal Zone Information ». $null si la machine n'expose aucun capteur (VM, nombreux postes fixes).
function Get-CpuTemp {
  $vals = @()
  try { $vals += Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop | ForEach-Object { $_.CurrentTemperature / 10 - 273.15 } } catch { }
  if (-not $vals) {
    try {
      $vals += Get-CimInstance Win32_PerfFormattedData_Counters_ThermalZoneInformation -ErrorAction Stop | ForEach-Object {
        if ($_.HighPrecisionTemperature) { $_.HighPrecisionTemperature / 10 - 273.15 } elseif ($_.Temperature) { $_.Temperature - 273.15 }
      }
    } catch { }
  }
  # Hors 1–149 °C : valeur aberrante (certaines cartes renvoient 0 K ou une constante).
  $ok = @($vals | Where-Object { $_ -gt 1 -and $_ -lt 150 })
  if (-not $ok) { return $null }
  return [Math]::Round(($ok | Measure-Object -Maximum).Maximum, 0)
}

function Get-Metrics {
  $os = Get-CimInstance Win32_OperatingSystem
  $cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
  $disk = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $env:SystemDrive)
  $now = Get-NetBytes
  if (-not $script:PrevNet) { $script:PrevNet = $now; Start-Sleep -Seconds 1; $now = Get-NetBytes }
  $dt = ($now.T - $script:PrevNet.T).TotalSeconds; if ($dt -le 0) { $dt = 1 }
  $in = [Math]::Max(0, ($now.Rx - $script:PrevNet.Rx) / 1024 / $dt); $out = [Math]::Max(0, ($now.Tx - $script:PrevNet.Tx) / 1024 / $dt)
  $script:PrevNet = $now
  $diskPct = $null; if ($disk -and $disk.Size) { $diskPct = [Math]::Round((1 - $disk.FreeSpace / $disk.Size) * 100, 1) }
  return [ordered]@{
    cpu = [Math]::Round([double]$cpu, 1)
    ram = [Math]::Round((1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize) * 100, 1)
    disk = $diskPct; netIn = [Math]::Round($in, 1); netOut = [Math]::Round($out, 1); temp = (Get-CpuTemp)
  }
}

function Get-HostInfo {
  $os = Get-CimInstance Win32_OperatingSystem
  $cs = Get-CimInstance Win32_ComputerSystem
  $kind = 'server'
  if ($os.ProductType -eq 1) { $kind = 'workstation' }
  if ("$($cs.Model) $($cs.Manufacturer)" -match 'Virtual|VMware|KVM|QEMU|Xen|HVM|VirtualBox') { $kind = 'vm' }
  $ip = ''
  try { $ip = (Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1).IPv4Address.IPAddress } catch { }
  $gpu = (Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'Basic|Microsoft' } | Select-Object -First 1).Name
  $display = ''
  try { $display = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).DisplayVersion } catch { }
  return [ordered]@{
    hostname = $env:COMPUTERNAME; platform = 'windows'; osId = 'windows'
    osName = ("{0} {1}" -f $os.Caption.Replace('Microsoft ', ''), $display).Trim(); osVersion = $os.Version; kernel = "build $($os.BuildNumber)"
    arch = $env:PROCESSOR_ARCHITECTURE; kind = $kind; ip = "$ip"; cores = [int]$cs.NumberOfLogicalProcessors
    ramMb = [int]($cs.TotalPhysicalMemory / 1MB); gpu = "$gpu"; uptimeSec = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
  }
}

function Get-Ports {
  try {
    return @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Sort-Object LocalPort, LocalAddress -Unique |
      ForEach-Object { [ordered]@{ port = [int]$_.LocalPort; addr = "$($_.LocalAddress)" } })
  } catch { return @() }
}

function Get-Updates([bool]$force) {
  $cache = Join-Path $SygnxHome 'updates.json'
  if (-not $force -and (Test-Path $cache) -and ((Get-Date) - (Get-Item $cache).LastWriteTime).TotalHours -lt 6) { return (Get-Content $cache -Raw | ConvertFrom-Json) }
  $pending = 0; $security = 0
  $items = New-Object System.Collections.ArrayList
  try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $res = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    foreach ($u in $res.Updates) {
      $pending++
      $isSec = $false
      foreach ($c in $u.Categories) { if ($c.Name -match 'Security|Sécurité') { $isSec = $true } }
      if ($u.MsrcSeverity) { $isSec = $true }
      if ($isSec) {
        $security++
        if ($items.Count -lt 100) {
          # Détail : article KB, gravité Microsoft et identifiants CVE corrigés par la mise à jour.
          $kb = @($u.KBArticleIDs | ForEach-Object { "KB$_" }) -join ','
          $cves = @($u.CveIDs | Select-Object -First 30 | ForEach-Object { "$_" })
          [void]$items.Add([ordered]@{ kb = $kb; title = "$($u.Title)"; severity = "$($u.MsrcSeverity)"; cves = $cves })
        }
      }
    }
  } catch { }
  $o = [ordered]@{ pending = $pending; security = $security; items = $items.ToArray() }
  try { $o | ConvertTo-Json -Depth 4 -Compress | Set-Content -Path $cache -Encoding UTF8 } catch { }
  return $o
}

function Get-PackageCount {
  $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
  return @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName }).Count
}

function New-Check([string]$id, [string]$status, [string]$detail) { return [ordered]@{ id = $id; status = $status; detail = $detail } }

function Get-Checks($updates) {
  $out = New-Object System.Collections.ArrayList
  try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if ($mp.AMServiceEnabled) {
      if ($mp.RealTimeProtectionEnabled) { [void]$out.Add((New-Check 'win.defender' 'pass' '')) } else { [void]$out.Add((New-Check 'win.defender' 'fail' 'RealTimeProtectionEnabled = False')) }
    }
  } catch { }
  try {
    $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
    if ($off.Count) { [void]$out.Add((New-Check 'win.firewall' 'fail' ("Profil(s) désactivé(s) : " + ($off -join ', ')))) } else { [void]$out.Add((New-Check 'win.firewall' 'pass' '')) }
  } catch { }
  try {
    if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) { [void]$out.Add((New-Check 'win.smb1' 'fail' 'EnableSMB1Protocol = True')) } else { [void]$out.Add((New-Check 'win.smb1' 'pass' '')) }
  } catch { }
  try {
    $ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
    $nla = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop).UserAuthentication
    if ($ts.fDenyTSConnections -eq 0 -and $nla -eq 0) { [void]$out.Add((New-Check 'win.rdp.nla' 'fail' 'RDP actif, NLA désactivée')) } else { [void]$out.Add((New-Check 'win.rdp.nla' 'pass' '')) }
  } catch { }
  if ([int]$updates.security -gt 0) { [void]$out.Add((New-Check 'win.updates' 'fail' "$($updates.security) mise(s) à jour de sécurité en attente")) } else { [void]$out.Add((New-Check 'win.updates' 'pass' '')) }
  try {
    $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    if ("$($bl.ProtectionStatus)" -eq 'On') { [void]$out.Add((New-Check 'win.bitlocker' 'pass' '')) } else { [void]$out.Add((New-Check 'win.bitlocker' 'fail' "Protection : $($bl.ProtectionStatus)")) }
  } catch { }
  try {
    $lua = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop).EnableLUA
    if ($lua -eq 0) { [void]$out.Add((New-Check 'win.uac' 'fail' 'EnableLUA = 0')) } else { [void]$out.Add((New-Check 'win.uac' 'pass' '')) }
  } catch { }
  try {
    $guest = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' }
    if ($guest -and $guest.Enabled) { [void]$out.Add((New-Check 'win.guest' 'fail' "Compte $($guest.Name) activé")) } else { [void]$out.Add((New-Check 'win.guest' 'pass' '')) }
  } catch { }
  $reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
  if ($reboot) { [void]$out.Add((New-Check 'win.reboot' 'fail' 'Redémarrage requis par Windows Update')) } else { [void]$out.Add((New-Check 'win.reboot' 'pass' '')) }
  return ,$out.ToArray()
}

# Audit Active Directory : uniquement sur un contrôleur de domaine disposant du module ActiveDirectory.
# Lecture seule (aucune modification de l'annuaire). Résultat mis en cache 1 h : les requêtes LDAP restent légères.
function Get-AdAudit([bool]$force) {
  try { if ((Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).ProductType -ne 2) { return $null } } catch { return $null }
  $cache = Join-Path $SygnxHome 'ad.json'
  if (-not $force -and (Test-Path $cache) -and ((Get-Date) - (Get-Item $cache).LastWriteTime).TotalMinutes -lt 60) {
    try { return (Get-Content $cache -Raw | ConvertFrom-Json) } catch { }
  }
  try { Import-Module ActiveDirectory -ErrorAction Stop } catch { return [ordered]@{ error = 'Module PowerShell ActiveDirectory introuvable (RSAT)' } }
  $names = { param($list) @($list | Select-Object -First 20 | ForEach-Object { "$($_.SamAccountName)" }) }
  $a = [ordered]@{ collectedAt = (Get-Date).ToUniversalTime().ToString('o') }
  try {
    $dom = Get-ADDomain -ErrorAction Stop
    $a.domain = "$($dom.DNSRoot)"; $a.forest = "$($dom.Forest)"; $a.netbios = "$($dom.NetBIOSName)"
    $a.dcs = @(Get-ADDomainController -Filter * -ErrorAction Stop | ForEach-Object { "$($_.HostName)" })
    $users = @(Get-ADUser -Filter 'Enabled -eq $true' -Properties LastLogonDate, PasswordNeverExpires, DoesNotRequirePreAuth, ServicePrincipalName, AdminCount, PasswordLastSet -ErrorAction Stop)
    $a.users = $users.Count
    $krb = Get-ADUser krbtgt -Properties PasswordLastSet -ErrorAction Stop
    $a.krbtgtAgeDays = [int]((Get-Date) - $krb.PasswordLastSet).TotalDays
    $da = @(Get-ADGroupMember -Identity "$($dom.DomainSID)-512" -Recursive -ErrorAction Stop | Where-Object { $_.objectClass -eq 'user' })
    $a.domainAdmins = & $names $da
    $a.domainAdminsCount = $da.Count
    $a.kerberoastableAdmins = & $names ($users | Where-Object { $_.ServicePrincipalName -and $_.AdminCount -eq 1 -and $_.SamAccountName -ne 'krbtgt' })
    $a.kerberoastable = @($users | Where-Object { $_.ServicePrincipalName -and $_.SamAccountName -ne 'krbtgt' }).Count
    $a.asrep = & $names ($users | Where-Object { $_.DoesNotRequirePreAuth })
    $limit = (Get-Date).AddDays(-180)
    $a.inactive180 = @($users | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt $limit }).Count
    $a.neverExpires = @($users | Where-Object { $_.PasswordNeverExpires -and -not $_.ServicePrincipalName }).Count
    $dcNames = @($a.dcs | ForEach-Object { ($_ -split '\.')[0].ToUpper() })
    $a.unconstrained = @(Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -ErrorAction Stop | Where-Object { $dcNames -notcontains "$($_.Name)".ToUpper() } | Select-Object -First 20 | ForEach-Object { "$($_.Name)" })
    $schema = (Get-ADRootDSE -ErrorAction Stop).schemaNamingContext
    $a.laps = [bool](Get-ADObject -SearchBase $schema -LDAPFilter '(|(lDAPDisplayName=msLAPS-Password)(lDAPDisplayName=ms-Mcs-AdmPwd))' -ErrorAction SilentlyContinue)
  } catch { $a.error = "Lecture de l'annuaire impossible : $($_.Exception.Message)" }
  try { $a.spoolerOnDc = ((Get-Service Spooler -ErrorAction Stop).Status -eq 'Running') } catch { }
  try { $a.lmCompat = [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop).LmCompatibilityLevel } catch { $a.lmCompat = 3 } # absent = valeur par défaut 3
  try {
    $pol = Join-Path $env:SystemRoot 'SYSVOL\domain\Policies'
    $a.gppPasswords = @(Get-ChildItem $pol -Recurse -Include Groups.xml, Services.xml, ScheduledTasks.xml, DataSources.xml, Drives.xml -ErrorAction SilentlyContinue |
      Select-String -Pattern 'cpassword="[^"]+' -List -ErrorAction SilentlyContinue | Select-Object -First 10 | ForEach-Object { $_.Path.Substring($pol.Length).TrimStart('\') })
  } catch { $a.gppPasswords = @() }
  try { $a | ConvertTo-Json -Depth 4 -Compress | Set-Content -Path $cache -Encoding UTF8 } catch { }
  return $a
}

$script:NextCursor = $null
# Lignes de commande envoyées au serveur (4688) : suppression des sauvegardes et PowerShell encodé. Tout le reste reste sur la machine.
$SuspiciousCmd = '(?i)vssadmin(\.exe)?"?\s+(delete|resize)|wmic(\.exe)?"?\s+shadowcopy|wbadmin(\.exe)?"?\s+delete|bcdedit(\.exe)?.*recoveryenabled|win32_shadowcopy|(powershell|pwsh)(\.exe)?"?\s.*\s[-/]e(nc|ncodedcommand|c)?\s'
function Get-Events {
  $cursorFile = Join-Path $SygnxHome 'events.cursor'
  $since = (Get-Date).AddHours(-1)
  if (Test-Path $cursorFile) { try { $since = [DateTime]::Parse((Get-Content $cursorFile -Raw).Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime() } catch { } }
  $sinceUtc = $since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
  $queries = @(
    @{ f = @{ LogName = 'System', 'Application'; Level = 1, 2, 3; StartTime = $since }; src = $null },
    @{ f = @{ LogName = 'System'; Id = 7045, 104; StartTime = $since }; src = 'system' },
    @{ f = @{ LogName = 'Security'; Id = 4625, 4740, 4720, 4724, 4728, 4732, 4756, 4698, 1102; StartTime = $since }; src = 'windows-security' },
    # Ouvertures de session Bureau à distance (type 10) uniquement : les autres types sont trop volumineux sur un contrôleur de domaine.
    @{ x = "*[System[(EventID=4624) and TimeCreated[@SystemTime>='$sinceUtc']] and EventData[Data[@Name='LogonType']='10']]"; log = 'Security'; src = 'windows-security' },
    # Créations de processus : seules les lignes de commande typiques des rançongiciels et de PowerShell encodé sont envoyées.
    @{ x = "*[System[(EventID=4688) and TimeCreated[@SystemTime>='$sinceUtc']]]"; log = 'Security'; src = 'windows-security'; keep = $SuspiciousCmd },
    @{ f = @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 5001, 5010, 5012; StartTime = $since }; src = 'defender' },
    @{ f = @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 8, 25, 255; StartTime = $since }; src = 'sysmon' },
    @{ f = @{ LogName = 'Microsoft-Windows-Hyper-V-VMMS-Admin', 'Microsoft-Windows-Hyper-V-Worker-Admin'; Level = 1, 2, 3; StartTime = $since }; src = 'hyperv' }
  )
  $list = New-Object System.Collections.ArrayList
  $max = $since
  foreach ($q in $queries) {
    try {
      if ($q.x) { $evs = Get-WinEvent -LogName $q.log -FilterXPath $q.x -MaxEvents 300 -ErrorAction Stop }
      else { $evs = Get-WinEvent -FilterHashtable $q.f -MaxEvents 300 -ErrorAction Stop }
    } catch { continue } # journal absent, illisible ou aucun événement
    foreach ($e in $evs) {
      if ($e.TimeCreated -le $since) { continue }
      if ($e.TimeCreated -gt $max) { $max = $e.TimeCreated }
      $level = switch ($e.Level) { 1 { 'critical' } 2 { 'error' } 3 { 'warning' } 5 { 'debug' } default { 'info' } }
      $src = $q.src; if (-not $src) { $src = $e.LogName.ToLower() }
      $msg = "$($e.Message)"; if (-not $msg) { $msg = "Événement $($e.Id) ($($e.ProviderName))" }
      $msg = ($msg -split "`r?`n")[0]; if ($msg.Length -gt 500) { $msg = $msg.Substring(0, 500) }
      $fields = [ordered]@{ event_id = "$($e.Id)"; provider = "$($e.ProviderName)" }
      try {
        if ($e.Id -eq 4625) { $fields.user = "$($e.Properties[5].Value)"; $fields.src_ip = "$($e.Properties[19].Value)"; if ($level -eq 'info') { $level = 'warning' } }
        elseif ($e.Id -eq 4624) { $fields.user = "$($e.Properties[5].Value)"; $fields.logon_type = "$($e.Properties[8].Value)"; $fields.src_ip = "$($e.Properties[18].Value)" }
        elseif ($e.Id -eq 4688) {
          $fields.cmd = "$($e.Properties[8].Value)"; $fields.image = "$($e.Properties[5].Value)"; $fields.user = "$($e.Properties[1].Value)"
          if ($fields.cmd.Length -gt 1000) { $fields.cmd = $fields.cmd.Substring(0, 1000) }
          if ($q.keep -and $fields.cmd -notmatch $q.keep) { continue }
        }
        elseif ($e.Id -eq 4698) { $fields.task = "$($e.Properties[4].Value)"; $fields.by = "$($e.Properties[1].Value)" }
        elseif ($e.Id -eq 4724) { $fields.user = "$($e.Properties[0].Value)"; $fields.by = "$($e.Properties[4].Value)" }
        elseif ($e.Id -eq 4740) { $fields.user = "$($e.Properties[0].Value)"; $fields.caller = "$($e.Properties[1].Value)"; $level = 'warning' }
        elseif ($e.Id -in 4728, 4732, 4756) { $fields.member = "$($e.Properties[0].Value)"; $fields.group = "$($e.Properties[2].Value)"; $fields.by = "$($e.Properties[6].Value)" }
        elseif ($e.Id -eq 4720) { $fields.user = "$($e.Properties[0].Value)"; $fields.by = "$($e.Properties[4].Value)" }
        elseif ($e.Id -eq 1102) { $level = 'critical' }
        elseif ($e.Id -in 1116, 1117) { $level = 'critical' }
      } catch { }
      [void]$list.Add([ordered]@{ ts = $e.TimeCreated.ToUniversalTime().ToString('o'); source = $src; level = $level; msg = $msg; fields = $fields })
    }
  }
  $script:NextCursor = $max.ToUniversalTime().ToString('o')
  return ,$list.ToArray()
}

function Get-Report([bool]$full, [bool]$forceUpdates, $jobResults) {
  $r = [ordered]@{ agent = @{ version = $AgentVersion }; metrics = (Get-Metrics) }
  if ($full) {
    $upd = Get-Updates $forceUpdates
    $r.host = Get-HostInfo; $r.ports = Get-Ports; $r.updates = $upd; $r.packages = Get-PackageCount; $r.checks = Get-Checks $upd
    $ad = Get-AdAudit $forceUpdates; if ($ad) { $r.ad = $ad }
  }
  $r.events = Get-Events
  if ($jobResults -and $jobResults.Count) { $r.jobResults = $jobResults }
  return $r
}

# ---------------------------------------------------------------- Configuration
function Get-Conf {
  if (-not (Test-Path $ConfPath)) { Stop-WithError "agent non enrôlé ($ConfPath absent)." }
  $c = Get-Content $ConfPath -Raw | ConvertFrom-Json
  if ($c.allowHttp) { $env:SYGNX_ALLOW_HTTP = '1' } # autorisation donnée à l'installation (test local uniquement)
  return @{ Url = $c.url; Id = $c.agentId; Secret = (Unprotect-Secret $c.secret); Interval = [int]$c.interval }
}

function Protect-Folder([string]$path) {
  New-Item -ItemType Directory -Force -Path $path | Out-Null
  # Seuls SYSTEM et les Administrateurs ont accès (SID universels : indépendants de la langue de Windows).
  & icacls.exe $path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
}

function Invoke-Enroll([string]$url, [string]$token) {
  if (-not $url) { Stop-WithError 'adresse de la console manquante (SYGNX_URL).' }
  if (-not $token) { Stop-WithError "jeton d'enrôlement manquant (SYGNX_TOKEN)." }
  $url = $url.TrimEnd('/')
  Set-Transport $url
  if ($SygnxHome -eq (Join-Path $env:ProgramData 'Sygnx')) { Protect-Folder $SygnxHome } else { New-Item -ItemType Directory -Force -Path $SygnxHome | Out-Null }
  $r = Invoke-Api $url '/api/agent/enroll' ([ordered]@{ token = $token; agent = @{ version = $AgentVersion }; host = (Get-HostInfo) }) ''
  if ($r.Status -ne 200) {
    switch ($r.Code) {
      'https_obligatoire' { Stop-WithError "enrôlement refusé (HTTP $($r.Status), https_obligatoire) : le serveur n'accepte pas d'agent en HTTP. Utilisez l'adresse HTTPS de la console ; pour un test isolé seulement, mettez SYGNX_ALLOW_HTTP_AGENTS=1 dans le .env du serveur puis « docker compose up -d »." }
      'jeton_invalide' { Stop-WithError "enrôlement refusé (HTTP $($r.Status), jeton_invalide) : jeton inconnu, expiré, révoqué ou déjà utilisé le nombre de fois prévu. Générez-en un nouveau dans « Déployer un agent »." }
      'trop_de_tentatives' { Stop-WithError "enrôlement refusé (HTTP $($r.Status)) : trop de tentatives, réessayez dans une minute." }
      default {
        if ($r.Status -eq 0) { Stop-WithError "serveur injoignable à $url (adresse, port, pare-feu ou certificat ?) : $($r.Error)" }
        Stop-WithError "enrôlement refusé (HTTP $($r.Status)$(if ($r.Code) { ", $($r.Code)" })) : $($r.Error)"
      }
    }
  }
  $conf = [ordered]@{ url = $url; agentId = $r.Body.agentId; secret = (Protect-Secret ("{0}.{1}" -f $r.Body.agentId, $r.Body.secret)); interval = [int]$r.Body.interval; allowHttp = ($url -like 'http://*') }
  $conf | ConvertTo-Json -Compress | Set-Content -Path $ConfPath -Encoding UTF8
  Write-Log "machine enrôlée (identifiant $($r.Body.agentId))."
}

# ---------------------------------------------------------------- Installations du catalogue (liste blanche figée dans ce script)
# Le serveur ne peut demander qu'un nom d'outil ci-dessous ; aucune commande arbitraire n'est acceptée.
function Install-Sysmon {
  $dir = Join-Path $SygnxHome 'sysmon'; New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $zip = Join-Path $dir 'Sysmon.zip'
  Invoke-WebRequest -UseBasicParsing -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -TimeoutSec 120
  Expand-Archive -Path $zip -DestinationPath $dir -Force
  $exe = Join-Path $dir 'Sysmon64.exe'
  $sig = Get-AuthenticodeSignature $exe
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "signature Microsoft invalide : $($sig.Status)" }
  $existing = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
  if ($existing) { $out = & $exe -accepteula -c 2>&1 | Out-String } else { $out = & $exe -accepteula -i 2>&1 | Out-String }
  if ($LASTEXITCODE -ne 0) { throw "Sysmon : code $LASTEXITCODE $out" }
  return "Sysmon installé (signature Microsoft vérifiée). Événements remontés : injection de thread (8), altération de Sysmon (25)."
}
function Set-DefenderHardening {
  Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -PUAProtection Enabled -EnableNetworkProtection Enabled -CloudBlockLevel High -DisableRealtimeMonitoring $false -ErrorAction Stop
  return 'Defender durci : protection cloud avancée, blocage des applications potentiellement indésirables, protection réseau, temps réel actif.'
}
function Set-AuditPolicy {
  $subs = 'Logon', 'Logoff', 'Account Lockout', 'User Account Management', 'Security Group Management', 'Process Creation', 'Audit Policy Change', 'Sensitive Privilege Use', 'Security System Extension'
  foreach ($s in $subs) { & auditpol.exe /set /subcategory:"$s" /success:enable /failure:enable | Out-Null }
  New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Out-Null
  Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
  & wevtutil.exe sl Security /ms:1073741824 | Out-Null
  return "Stratégie d'audit avancée appliquée ($($subs.Count) sous-catégories, ligne de commande des processus, journal Sécurité porté à 1 Go)."
}
function Invoke-CatalogJob([string]$action) {
  $parts = $action -split ':', 2; $verb = $parts[0]; $tool = $parts[1]
  if ($verb -eq 'install') {
    switch ($tool) {
      'sysmon' { return Install-Sysmon }
      'defender-hardening' { return Set-DefenderHardening }
      'audit-policy' { return Set-AuditPolicy }
    }
  } elseif ($verb -eq 'remove' -and $tool -eq 'sysmon') {
    $exe = Join-Path $SygnxHome 'sysmon\Sysmon64.exe'
    if (Test-Path $exe) { & $exe -u force 2>&1 | Out-Null }
    return 'Sysmon désinstallé.'
  }
  throw "Outil non autorisé ou indisponible sous Windows : $tool"
}

# ---------------------------------------------------------------- Identité réseau (nom, adresse IP)
# Arithmétique sur Int64 : sous PowerShell 5.1, le littéral 0xFFFFFFFF vaut -1 (Int32), d'où aucun opérateur binaire sur 32 bits ici.
function ConvertTo-IpInt([string]$a) { $o = $a.Split('.') | ForEach-Object { [int64]$_ }; return [int64]($o[0] * 16777216 + $o[1] * 65536 + $o[2] * 256 + $o[3]) }
function Test-Ipv4([string]$a) {
  if ($a -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') { return $false }
  foreach ($o in $a.Split('.')) { if ([int]$o -gt 255 -or ($o.Length -gt 1 -and $o.StartsWith('0'))) { return $false } }
  return $true
}
function Test-SygnxReachable([string]$url) {
  for ($i = 0; $i -lt 6; $i++) {
    try { $r = Invoke-WebRequest -Uri "$url/healthz" -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop; if ($r.StatusCode -eq 200) { return $true } } catch { }
    Start-Sleep -Seconds 5
  }
  return $false
}
function Set-SygnxHostname([string]$new) {
  if ($new -notmatch '^[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?$') { throw "Nom invalide : $new (sous Windows : 15 caractères au plus, lettres minuscules, chiffres et tirets)." }
  $old = $env:COMPUTERNAME
  if ($new -ieq $old) { return "La machine s'appelle déjà $new." }
  $cs = Get-CimInstance Win32_ComputerSystem
  if ($cs.PartOfDomain) { throw "Machine membre du domaine $($cs.Domain) : le renommage exige un compte du domaine. Sur la machine : Rename-Computer -NewName $new -DomainCredential (Get-Credential) -Restart" }
  Rename-Computer -NewName $new -Force -ErrorAction Stop -WarningAction SilentlyContinue
  return "Nom de la machine : $old → $new. Effectif au prochain redémarrage (par exemple : shutdown /r /t 300)."
}
function Set-SygnxIp([string]$new, [string]$url) {
  if (-not (Test-Ipv4 $new)) { throw "Adresse IPv4 invalide : $new" }
  $cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | Select-Object -First 1
  if (-not $cfg) { throw "Aucune interface active avec passerelle par défaut : impossible de savoir quelle interface modifier." }
  $idx = $cfg.InterfaceIndex; $gw = "$(@($cfg.IPv4DefaultGateway)[0].NextHop)"
  $cur = Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1
  $src = "$($cur.IPAddress)"; $pfx = [int]$cur.PrefixLength
  if ($new -eq $src) { return "La machine a déjà l'adresse $new." }
  $size = [int64][math]::Pow(2, 32 - $pfx)   # nombre d'adresses du sous-réseau
  $n = ConvertTo-IpInt $new; $s = ConvertTo-IpInt $src; $hp = $n % $size
  if ([math]::Floor($n / $size) -ne [math]::Floor($s / $size)) { throw "$new n'est pas dans le sous-réseau de l'interface ($src/$pfx). Pour changer de réseau, changez d'abord le VLAN ou le DHCP, puis l'adresse." }
  if ($hp -eq 0 -or $hp -eq $size - 1) { throw "$new est l'adresse du réseau ou de diffusion de $src/$pfx." }
  if ($new -eq $gw) { throw "$new est l'adresse de la passerelle." }
  if (Test-Connection -ComputerName $new -Count 2 -Quiet -ErrorAction SilentlyContinue) { throw "L'adresse $new répond déjà sur le réseau : elle est utilisée par une autre machine." }
  $dhcp = (Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4).Dhcp -eq 'Enabled'
  $dns = @((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses)
  $restore = {
    Remove-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetIPAddress -InterfaceIndex $idx -IPAddress $new -Confirm:$false -ErrorAction SilentlyContinue
    if ($dhcp) { Set-NetIPInterface -InterfaceIndex $idx -Dhcp Enabled; Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses; ipconfig /renew | Out-Null }
    else { New-NetIPAddress -InterfaceIndex $idx -IPAddress $src -PrefixLength $pfx -DefaultGateway $gw -ErrorAction SilentlyContinue | Out-Null; if ($dns.Count) { Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $dns } }
  }
  $log = "Interface $($cfg.InterfaceAlias) : $src/$pfx → $new/$pfx, passerelle $gw$(if ($dhcp) { ' (DHCP désactivé)' })."
  try {
    if ($dhcp) { Set-NetIPInterface -InterfaceIndex $idx -Dhcp Disabled -ErrorAction Stop }
    Remove-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetIPAddress -InterfaceIndex $idx -IPAddress $src -Confirm:$false -ErrorAction Stop
    New-NetIPAddress -InterfaceIndex $idx -IPAddress $new -PrefixLength $pfx -DefaultGateway $gw -ErrorAction Stop | Out-Null
    if ($dns.Count) { Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $dns }
  } catch { & $restore; throw "$log Échec de l'application ($($_.Exception.Message)) : retour à $src." }
  Start-Sleep -Seconds 3
  if (-not (Get-NetIPAddress -InterfaceIndex $idx -IPAddress $new -ErrorAction SilentlyContinue)) { & $restore; throw "$log La nouvelle adresse n'apparaît pas : retour à $src." }
  if (-not (Test-SygnxReachable $url)) { & $restore; throw "$log La machine ne joint plus Sygnx avec $new : retour automatique à $src." }
  return "$log Adresse appliquée et vérifiée : la machine joint Sygnx avec $new."
}

# ---------------------------------------------------------------- Boucle
$JobLabels = @{ 'refresh' = 'Inventaire et contrôles rafraîchis.'; 'logs-flush' = 'Journaux envoyés.' }
function Send-Report($conf, [bool]$full, [bool]$forceUpdates, $jobResults) {
  $report = Get-Report $full $forceUpdates $jobResults
  $r = Invoke-Api $conf.Url '/api/agent/report' $report $conf.Secret
  if ($r.Status -eq 200 -and $script:NextCursor) { Set-Content -Path (Join-Path $SygnxHome 'events.cursor') -Value $script:NextCursor -Encoding ASCII }
  return $r
}

function Invoke-Run {
  $conf = Get-Conf
  Set-Transport $conf.Url
  $interval = $conf.Interval; if ($interval -lt 10) { $interval = 30 }
  $failures = 0; $lastFull = [DateTime]::MinValue
  Write-Log "démarrage (version $AgentVersion, serveur $($conf.Url))"
  while ($true) {
    $full = ((Get-Date) - $lastFull).TotalMinutes -ge 10
    $r = Send-Report $conf $full $false $null
    if ($r.Status -eq 200) {
      $failures = 0; if ($full) { $lastFull = Get-Date }
      if ($r.Body.interval) { $interval = [int]$r.Body.interval }
      if ($r.Body.jobs -and @($r.Body.jobs).Count) {
        $results = New-Object System.Collections.ArrayList; $force = $false
        foreach ($j in @($r.Body.jobs)) {
          $rc = 0
          if ($j.action -eq 'updates-check') { $force = $true; $out = 'Recherche des mises à jour effectuée.' }
          elseif ($JobLabels.ContainsKey($j.action)) { $out = $JobLabels[$j.action] }
          elseif ("$($j.action)" -match '^set-hostname:([a-z0-9-]{1,63})$') { try { $out = Set-SygnxHostname $Matches[1] } catch { $rc = 1; $out = "$($_.Exception.Message)" } }
          elseif ("$($j.action)" -match '^set-ip:((\d{1,3}\.){3}\d{1,3})$') { try { $out = Set-SygnxIp $Matches[1] $conf.Url } catch { $rc = 1; $out = "$($_.Exception.Message)" } }
          elseif ("$($j.action)" -match '^(install|remove):[a-z0-9-]{2,40}$') { try { $out = Invoke-CatalogJob "$($j.action)" } catch { $rc = 1; $out = "Échec : $($_.Exception.Message)" } }
          else { $rc = 1; $out = "Action non autorisée par l'agent : $($j.action)" } # liste blanche côté agent aussi
          Write-Log "tâche $($j.id) ($($j.action)) -> code $rc"
          [void]$results.Add([ordered]@{ id = "$($j.id)"; exitCode = $rc; output = $out })
        }
        $r2 = Send-Report $conf $true $force $results.ToArray()
        if ($r2.Status -eq 200) { $lastFull = Get-Date }
      }
    } elseif ($r.Status -eq 410 -or $r.Status -eq 401) {
      Write-Log "agent révoqué ou secret refusé (HTTP $($r.Status)) : arrêt. Désinstallez-le ou réenrôlez la machine."
      try { Disable-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null } catch { }
      exit 0
    } else {
      $failures++
      Write-Log "envoi impossible (HTTP $($r.Status), échec n°$failures) : $($r.Error)"
    }
    $wait = $interval
    if ($failures -gt 0) { $wait = [Math]::Min(600, $interval * [Math]::Pow(2, [Math]::Min(4, $failures))) }
    Start-Sleep -Seconds $wait
  }
}

# ---------------------------------------------------------------- Installation
function Invoke-Install {
  if (-not (Test-Admin)) { Stop-WithError 'lancez PowerShell en tant qu''administrateur.' }
  # Idempotent (script de démarrage GPO, Intune…) : une machine déjà enrôlée n'est pas réinstallée, sauf SYGNX_FORCE=1.
  if ((Test-Path $ConfPath) -and (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) -and (Get-Opt 'SYGNX_FORCE' '') -ne '1') {
    Write-Log 'agent déjà installé et enrôlé : rien à faire (SYGNX_FORCE=1 pour réinstaller).'; return
  }
  $url = Get-Opt 'SYGNX_URL' $Preset.Url; $token = Get-Opt 'SYGNX_TOKEN' $Preset.Token
  if (-not $url) { Stop-WithError 'adresse de la console manquante (SYGNX_URL).' }
  Set-Transport $url.TrimEnd('/')
  Write-Log "installation de l'agent $AgentVersion vers $url"
  Protect-Folder $SygnxHome
  New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
  & icacls.exe $BinDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null

  # Copie de l'agent : depuis ce fichier s'il est local, sinon téléchargé depuis la console. Le jeton n'est jamais recopié.
  $src = $null
  if ($PSCommandPath -and (Test-Path $PSCommandPath)) { $src = Get-Content $PSCommandPath -Raw -Encoding UTF8 }
  if (-not $src -or $src -notmatch 'SYGNX_AGENT_SCRIPT') { $src = (Invoke-WebRequest -Uri ($url.TrimEnd('/') + '/agent/sygnx-agent.ps1') -UseBasicParsing -TimeoutSec 60).Content }
  if ($src -notmatch 'SYGNX_AGENT_SCRIPT') { Stop-WithError "fichier d'agent invalide." }
  $src = $src -replace "Token = '[^']*'", "Token = '__SYGNX_TOKEN__'"
  [IO.File]::WriteAllText($BinPath, $src, (New-Object Text.UTF8Encoding($true)))

  Invoke-Enroll $url $token

  $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" run' -f $BinPath)
  $trigger = New-ScheduledTaskTrigger -AtStartup
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
  $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description 'Agent Sygnx : supervision et sécurité' -Force | Out-Null
  Start-ScheduledTask -TaskName $TaskName
  Write-Log 'agent installé et démarré. La machine apparaît dans la console sous 1 minute.'
}

function Invoke-Uninstall {
  if (-not (Test-Admin)) { Stop-WithError 'lancez PowerShell en tant qu''administrateur.' }
  try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch { }
  try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch { }
  Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like "*$BinPath*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $BinDir, $SygnxHome
  Write-Log 'agent désinstallé. Pensez à révoquer la machine dans la console (Inventaire › Agents).'
}

function Show-Status {
  $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  if ($t) { "Tâche planifiée : $($t.State)" } else { 'Tâche planifiée : absente' }
  if (Test-Path $ConfPath) { $c = Get-Content $ConfPath -Raw | ConvertFrom-Json; "Serveur : $($c.url)"; "Agent : $($c.agentId)" }
}

$Action = 'install'
if ($args.Count -gt 0) { $Action = "$($args[0])".ToLower() }
switch ($Action) {
  'install' { Invoke-Install }
  'uninstall' { Invoke-Uninstall }
  'status' { Show-Status }
  'enroll' { Invoke-Enroll (Get-Opt 'SYGNX_URL' $Preset.Url) (Get-Opt 'SYGNX_TOKEN' $Preset.Token) }
  'once' { $c = Get-Conf; Set-Transport $c.Url; $r = Send-Report $c $true $false $null; "HTTP $($r.Status)"; $r.Body | ConvertTo-Json -Compress }
  'collect' { Get-Report $true $false $null | ConvertTo-Json -Depth 8 }
  'run' { Invoke-Run }
  'version' { $AgentVersion }
  default { Write-Host 'Usage : sygnx-agent.ps1 install|uninstall|status|enroll|once|collect|run|version'; exit 2 }
}
