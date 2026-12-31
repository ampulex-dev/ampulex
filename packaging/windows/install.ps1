# Installs or upgrades Ampulex as a service of Windows. In a terminal of an
# administrator, with Windows PowerShell 5.1 or PowerShell 7:
#
#   powershell -ExecutionPolicy Bypass -File install.ps1                                      from a release
#   powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1 target\release    from a build
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
#
# Uninstalling keeps the configuration and data in C:\ProgramData\Ampulex.
param(
    # The directory with ampulexd.exe and ampulex.exe. In a release, they are
    # beside this script.
    [string] $Programs = $PSScriptRoot,
    [switch] $Uninstall,
    # Also gives the service all files in its directory, such as copied ones.
    [switch] $Repair
)
$ErrorActionPreference = 'Stop'

$name = 'ampulexd'
# An account that exists only for this service and has no rights of its own.
$account = "NT SERVICE\$name"
$target = Join-Path $env:ProgramFiles 'Ampulex'
$settings = Join-Path $env:ProgramData 'Ampulex'
$program = Join-Path $target 'ampulexd.exe'
$messages = Join-Path $settings 'data\messages.log'

# Programs report a failure only by their exit code.
function Invoke-Program([string] $File, [string[]] $Arguments) {
    $output = & $File @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$File $($Arguments -join ' ') failed with exit code ${LASTEXITCODE}: $($output -join ' ')"
    }
}

function Stop-Ampulex {
    $strangers = @(Get-Process -IncludeUserName | Where-Object { $_.Path -eq $program -and $_.UserName -ne $account })
    if ($strangers) { throw "$program also runs outside the service: end process $($strangers.Id -join ', ') first" }
    $service = Get-Service $name -ErrorAction SilentlyContinue
    if ($service -and $service.Status -ne 'Stopped') {
        Stop-Service $name
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(40))
    }
    # The proxy is a process of its own and ends a moment later. Whatever else
    # runs as the service could change its files while this script works.
    foreach ($process in @(Get-Process -IncludeUserName | Where-Object UserName -eq $account)) {
        if (-not $process.WaitForExit(10000)) { $process.Kill(); $process.WaitForExit() }
    }
}

# The settings, closed to all but administrators, the system and the service.
#
# Any user may create directories in C:\ProgramData, and a handle from before a
# directory was closed can still change it. So this makes a new one, which is
# closed from the start, and uses an existing one only if it was made here.
function Initialize-Settings {
    $sid = [Security.Principal.SecurityIdentifier]
    $administrators = New-Object $sid 'S-1-5-32-544'
    $trusted = $administrators, (New-Object $sid 'S-1-5-18'), ([Security.Principal.NTAccount] $account).Translate($sid)
    $list = New-Object Security.AccessControl.DirectorySecurity
    $list.SetOwner($administrators)
    $list.SetAccessRuleProtection($true, $false)
    foreach ($user in $trusted) {
        $list.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $user, 'FullControl',
                'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    # Neither changes a directory that exists.
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $null = [IO.FileSystemAclExtensions]::CreateDirectory($list, $settings)
    } else {
        $null = [IO.Directory]::CreateDirectory($settings, $list)
    }
    $found = Get-Acl -LiteralPath $settings
    # Explorer adds an entry for an administrator who opens the directory.
    $known = $trusted + $identity.Identity.User
    $strangers = @($found.GetAccessRules($true, $true, $sid).IdentityReference | Where-Object { $_ -notin $known })
    $is_link = (Get-Item -Force -LiteralPath $settings).Attributes -band [IO.FileAttributes]::ReparsePoint
    if ($is_link -or $found.GetOwner($sid) -ne $administrators -or -not $found.AreAccessRulesProtected -or $strangers) {
        throw ("$settings was not made by this script, so other users may have changed it. Rename it and run " +
            "this again. Accounts with access that are not expected: $(@($strangers) -join ', '). " +
            'To keep your settings, see "Windows" in docs/configuration.md')
    }
}

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'install.ps1: run it in a terminal of an administrator'
}

if ($Uninstall) {
    Stop-Ampulex
    if (Get-Service $name -ErrorAction SilentlyContinue) { Invoke-Program sc.exe @('delete', $name) }
    Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }
    Write-Output "Ampulex is removed. Configuration and data are still in $settings."
    return
}

$files = foreach ($file in 'ampulexd.exe', 'ampulex.exe') {
    $path = Join-Path $Programs $file
    if (-not (Test-Path -LiteralPath $path)) {
        throw "install.ps1: $path is missing | usage: install.ps1 [directory with ampulexd.exe and ampulex.exe | -Uninstall]"
    }
    $path
}

# What can fail comes before the stop, because the network may need this DNS.
$null = New-Item -ItemType Directory -Force $target
Copy-Item -LiteralPath $files[1] -Destination $target -Force
Copy-Item -LiteralPath $files[0] -Destination "$program.new" -Force
# Disabled until everything is in place, so that an installation that failed
# does not start with Windows, with other rights or with files of someone else.
if (-not (Get-Service $name -ErrorAction SilentlyContinue)) {
    $command = "`"$program`" --config `"$settings\ampulex.toml`" --data `"$settings\data`" service"
    $null = New-Service -Name $name -DisplayName 'Ampulex' -StartupType Disabled `
        -Description 'Network-wide DNS filter with a control panel' -BinaryPathName $command
}
Invoke-Program sc.exe @('config', $name, 'obj=', $account)
# Starts again after a crash or a failed start.
Invoke-Program sc.exe @('failure', $name, 'reset=', '86400', 'actions=', 'restart/5000/restart/5000/restart/60000')
Invoke-Program sc.exe @('failureflag', $name, '1')
Initialize-Settings
Stop-Ampulex
Move-Item -LiteralPath "$program.new" -Destination $program -Force

# Only on request, because an administrator had better not follow the service
# through directories that it can change.
if ($Repair -and (Get-ChildItem -Force $settings)) {
    Invoke-Program icacls.exe @("$settings\*", '/setowner', '*S-1-5-32-544', '/T', '/Q')
    Invoke-Program icacls.exe @("$settings\*", '/reset', '/T', '/Q')
}
Set-Service $name -StartupType Automatic
# Windows asks nobody about a service, it only blocks it.
Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$null = New-NetFirewallRule -Name $name -DisplayName 'Ampulex' -Direction Inbound -Action Allow `
    -Program $program -Profile Domain, Private

Start-Service $name
Write-Output "Ampulex is running. Its messages are in $messages."
Write-Output 'Other devices reach it only while Windows treats this network as private.'
# Only what an address can contain goes to the terminal of the administrator.
$setup = Get-Content -LiteralPath $messages -Encoding UTF8 |
    Select-String 'finish the setup at (https?://(?:<this server>|[\w.:\[\]-]+)(?::\d+)?/#setup=\w+)$'
if ($setup) { Write-Output "Finish the setup at $($setup.Matches[0].Groups[1].Value -replace '<this server>', 'localhost')" }
