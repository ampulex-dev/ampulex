# Installs the service on this machine, tries it and removes it again. For CI,
# in a terminal of an administrator:
#
#   packaging\windows\test-service.ps1 <directory with tipitid.exe and tipiti.exe>
param([Parameter(Mandatory)] [string] $Programs)
$ErrorActionPreference = 'Stop'

$install = Join-Path $PSScriptRoot 'install.ps1'
$settings = Join-Path $env:ProgramData 'Tipiti'
$tipitid = Join-Path $env:ProgramFiles 'Tipiti\tipitid.exe'
$tipiti = Join-Path $env:ProgramFiles 'Tipiti\tipiti.exe'
if ((Test-Path $settings) -or (Get-Service tipitid -ErrorAction SilentlyContinue)) {
    throw "this machine has Tipiti already | expected: no service tipitid and no $settings"
}

$script:failures = 0
function Assert-Equal([string] $What, [string] $Expected, [string] $Received) {
    if ($Expected -ceq $Received) { Write-Output "ok: $What"; return }
    Write-Output "FAILED: $What | expected: $Expected | received: $Received"
    $script:failures++
}
function Get-MainProcess { (Get-CimInstance Win32_Service -Filter "Name='tipitid'").ProcessId }
# Waits up to 30 s until the block gives something true.
function Wait-Until([scriptblock] $Condition) {
    for ($try = 0; $try -lt 60; $try++) {
        if (& $Condition) { return 'yes' }
        Start-Sleep -Milliseconds 500
    }
    'no'
}
function Test-Health { & $tipitid health | Out-Null; $LASTEXITCODE -eq 0 }

try {
    # A directory from before, as anyone can make it, and a link.
    $outside = Join-Path $env:TEMP 'tipiti-outside'
    $null = New-Item -ItemType Directory -Force $outside
    $before = (Get-Acl $outside).Sddl
    foreach ($kind in 'Directory', 'Junction') {
        if ($kind -eq 'Junction') { $null = New-Item -ItemType Junction -Path $settings -Value $outside }
        else { $null = New-Item -ItemType Directory $settings }
        $message = try { & $install $Programs; 'installed' } catch { "$_" }
        Assert-Equal "it refuses a $kind from before" 'True' "$($message -like "$settings was not made by this script*")"
        Assert-Equal 'a refused installation does not start with Windows' 'Disabled Stopped' `
            "$((Get-Service tipitid).StartType) $((Get-Service tipitid).Status)"
        [IO.Directory]::Delete($settings)
    }
    Assert-Equal 'nothing behind the link changed' $before (Get-Acl $outside).Sddl
    [IO.Directory]::Delete($outside)

    $output = & $install $Programs
    Assert-Equal 'the setup address is shown' 'True' "$([bool]($output -match 'setup at https://\S+:8053/#setup=\w+'))"
    Assert-Equal 'it runs' 'Running' (Get-Service tipitid).Status
    Assert-Equal 'it starts with Windows' 'Automatic' (Get-Service tipitid).StartType

    # Settings from elsewhere, as the guide moves them. The list of the copy is
    # that of a run in a terminal.
    Stop-Service tipitid
    $config = "[dns]`nbind = [`"loopback`"]`nport = 5399`n[panel]`nbind = [`"loopback`"]`nport = 18053`n[filter]`nlist = []`n"
    [IO.File]::WriteAllText((Join-Path $settings 'tipiti.toml'), $config)
    icacls.exe "$settings\data" /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    $output = & $install $Programs -Repair
    Assert-Equal 'the new settings are in use' 'True' "$([bool]($output -match 'setup at https://\S+:18053/#setup=\w+'))"
    Assert-Equal 'it answers DNS' 'yes' (Wait-Until { Test-Health })
    $first = Get-MainProcess
    $owner = Invoke-CimMethod (Get-CimInstance Win32_Process -Filter "ProcessId=$first") -MethodName GetOwner
    Assert-Equal 'it has its own account' 'NT SERVICE\tipitid' "$($owner.Domain)\$($owner.User)"

    $allowed = { param($Path) ((Get-Acl $Path).Access.IdentityReference.Value | Sort-Object -Unique) -join ', ' }
    $expected = 'BUILTIN\Administrators, NT AUTHORITY\SYSTEM, NT SERVICE\tipitid'
    foreach ($path in $settings, "$settings\tipiti.toml", "$settings\data", "$settings\data\messages.log") {
        Assert-Equal "nobody else reads $path" $expected (& $allowed $path)
    }

    $null = & $tipiti set filter.update_hours 13
    Assert-Equal 'it can write its configuration' '1' `
        "$(@(Select-String -LiteralPath "$settings\tipiti.toml" -Pattern 'update_hours = 13').Count)"
    $null = & $tipiti set proxy.enabled true
    Assert-Equal 'the proxy runs beside it' 'yes' (Wait-Until { @(Get-Process tipitid).Count -eq 2 })

    Stop-Process -Id $first -Force
    Assert-Equal 'it comes back after a crash' 'yes' `
        (Wait-Until { (Get-MainProcess) -notin 0, $first -and (Test-Health) })

    # As Explorer does it for an administrator who opens the directory.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    icacls.exe $settings /grant "*${me}:(OI)(CI)F" /Q | Out-Null
    $output = & $install $Programs
    Assert-Equal 'an upgrade keeps the settings' '13' "$(& $tipiti get filter.update_hours)"
    Assert-Equal 'the messages of the last start are kept' 'True' "$(Test-Path "$settings\data\messages.old")"

    icacls.exe $settings /grant '*S-1-5-32-545:(OI)(CI)R' /Q | Out-Null
    $message = try { & $install $Programs; 'installed' } catch { "$_" }
    Assert-Equal 'it names others with access, and DNS goes on' 'True True' `
        "$($message -like '*not expected: S-1-5-32-545.*') $(Test-Health)"
    icacls.exe $settings /remove '*S-1-5-32-545' /Q | Out-Null

    # It would keep the program from being replaced, after DNS has stopped.
    $other = Start-Process $tipitid -ArgumentList '--config', "$env:TEMP\tipiti-other.toml", '--data', "$env:TEMP\tipiti-other" `
        -PassThru -WindowStyle Hidden
    $message = try { & $install $Programs; 'installed' } catch { "$_" }
    Assert-Equal 'it asks to end a run in a terminal, and DNS goes on' 'True True' `
        "$($message -like '*outside the service*') $(Test-Health)"
    Stop-Process -InputObject $other -Force
    $other.WaitForExit()
    Remove-Item "$env:TEMP\tipiti-other*" -Recurse -Force

    Stop-Service tipitid
    $service = Get-CimInstance Win32_Service -Filter "Name='tipitid'"
    Assert-Equal 'it stops without an error' 'Stopped 0' "$($service.State) $($service.ExitCode)"
    Assert-Equal 'no process is left' 'yes' (Wait-Until { -not (Get-Process tipitid -ErrorAction SilentlyContinue) })

    [IO.File]::WriteAllText((Join-Path $settings 'tipiti.toml'), 'nonsense')
    try { Start-Service tipitid -WarningAction SilentlyContinue } catch { Write-Output "as expected: $_" }
    Assert-Equal 'a failed start says why' 'yes' `
        (Wait-Until { Select-String -LiteralPath "$settings\data\messages.log" -Pattern 'tipiti.toml' -Quiet })

    $null = & $install -Uninstall
    Assert-Equal 'it is removed, and its settings stay' 'False False True' `
        "$([bool](Get-Service tipitid -ErrorAction SilentlyContinue)) $(Test-Path $tipitid) $(Test-Path "$settings\data")"
} finally {
    if ($script:failures -gt 0) { Get-Content "$settings\data\messages.*" -ErrorAction SilentlyContinue }
    $null = & $install -Uninstall
    Remove-Item -LiteralPath $settings -Recurse -Force -ErrorAction SilentlyContinue
}
if ($script:failures -gt 0) { throw "$script:failures checks failed" }
