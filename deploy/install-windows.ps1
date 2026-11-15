#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('Install', 'Start', 'Stop', 'Restart', 'Uninstall')] [string] $Operation,
    [string] $AgentPath,
    [string] $ConfigPath,
    [switch] $ReadSecurityLog,
    [switch] $RunAsLocalSystem
)

$ErrorActionPreference = 'Stop'
$serviceName = 'KellaAgent'
$program = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Kella'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Kella'
$state = Join-Path $data 'state'
$target = Join-Path $program 'kella-agent.exe'
$config = Join-Path $data 'agent.yaml'
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$readersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-573')
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the installer from an elevated PowerShell session.'
}

function Set-PrivateDirectory([string] $Path, [Security.Principal.SecurityIdentifier] $ServiceSid, [string] $Rights) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($adminsSid)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($identity in @($systemSid, $adminsSid)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $identity, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    if ($ServiceSid -and $ServiceSid -ne $systemSid) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $ServiceSid, $Rights, 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    if (Test-Path -LiteralPath $Path) {
        Assert-PrivateDirectory $Path
        Set-Acl -LiteralPath $Path -AclObject $acl
    } else {
        $directory = [IO.DirectoryInfo]::new($Path)
        if ($PSVersionTable.PSEdition -eq 'Desktop') { $directory.Create($acl) }
        else { [IO.FileSystemAclExtensions]::CreateDirectory($directory, $acl) }
        Assert-PrivateDirectory $Path
    }
}

function Assert-PrivateDirectory([string] $Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular directory at $Path"
    }
    $ownerSid = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier])
    if ($ownerSid -ne $adminsSid -and $ownerSid -ne $systemSid) { throw "Expected an administrator-owned directory at $Path" }
}

function Invoke-ServiceControl([string[]] $Arguments) {
    $result = & (Join-Path $env:SystemRoot 'System32\sc.exe') @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Service Control Manager failed with code $LASTEXITCODE. $result" }
}

function Wait-ServiceState([string] $Expected) {
    $service = Get-Service -Name $serviceName
    $service.WaitForStatus([ServiceProcess.ServiceControllerStatus]$Expected, [TimeSpan]::FromSeconds(30))
}

switch ($Operation) {
    Install {
        if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
            throw 'KellaAgent is already installed. Stop it and uninstall the service before reinstalling.'
        }
        if (-not $AgentPath -or -not $ConfigPath) { throw 'Install requires -AgentPath and -ConfigPath.' }
        foreach ($source in @($AgentPath, $ConfigPath)) {
            $item = Get-Item -LiteralPath $source -Force
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $item.FullName -in @($target, $config)) {
                throw 'Provide regular source files outside the installed paths.'
            }
        }
        Set-PrivateDirectory $program $null ''
        Set-PrivateDirectory $data $null ''
        Set-PrivateDirectory $state $null ''
        foreach ($destination in @($target, $config)) {
            if (Test-Path -LiteralPath $destination) {
                $item = Get-Item -LiteralPath $destination -Force
                if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw "Unsafe install destination at $destination"
                }
                Remove-Item -LiteralPath $destination
            }
        }
        Copy-Item -LiteralPath $AgentPath -Destination $target
        Copy-Item -LiteralPath $ConfigPath -Destination $config
        $serviceAccount = if ($RunAsLocalSystem) { 'LocalSystem' } else { 'NT AUTHORITY\LocalService' }
        $instance = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{
            Name = $serviceName
            DisplayName = 'Kella Agent'
            PathName = '"{0}" -service -config "{1}"' -f $target, $config
            ServiceType = [byte]16
            ErrorControl = [byte]1
            StartMode = 'Automatic'
            StartName = $serviceAccount
            DesktopInteract = $false
        }
        if ($instance.ReturnValue -ne 0) { throw "Could not create KellaAgent. SCM code $($instance.ReturnValue)." }
        try {
            Invoke-ServiceControl @('sidtype', $serviceName, 'unrestricted')
            $serviceSid = [Security.Principal.NTAccount]::new("NT SERVICE\$serviceName").Translate([Security.Principal.SecurityIdentifier])
            Set-PrivateDirectory $program $serviceSid 'ReadAndExecute'
            Set-PrivateDirectory $data $serviceSid 'ReadAndExecute'
            Set-PrivateDirectory $state $serviceSid 'Modify'
            if ($ReadSecurityLog -and -not $RunAsLocalSystem) {
                Add-LocalGroupMember -SID $readersSid -Member $serviceSid
            }
            $logKey = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$serviceName"
            New-Item -Path $logKey -Force | Out-Null
            New-ItemProperty -Path $logKey -Name EventMessageFile -Value (Join-Path $env:SystemRoot 'System32\EventCreate.exe') -PropertyType ExpandString -Force | Out-Null
            New-ItemProperty -Path $logKey -Name TypesSupported -Value 7 -PropertyType DWord -Force | Out-Null
            Invoke-ServiceControl @('failure', $serviceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/15000/restart/60000')
            Invoke-ServiceControl @('failureflag', $serviceName, '1')
        } catch {
            if ($serviceSid -and $ReadSecurityLog -and -not $RunAsLocalSystem) {
                Remove-LocalGroupMember -SID $readersSid -Member $serviceSid -ErrorAction SilentlyContinue
            }
            Invoke-ServiceControl @('delete', $serviceName)
            throw
        }
        Write-Output 'KellaAgent installed. Run the Start operation to connect.'
    }
    Start { Start-Service -Name $serviceName; Wait-ServiceState 'Running' }
    Stop { Stop-Service -Name $serviceName; Wait-ServiceState 'Stopped' }
    Restart { Restart-Service -Name $serviceName; Wait-ServiceState 'Running' }
    Uninstall {
        $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($service) {
            if ($service.Status -ne 'Stopped') { Stop-Service -Name $serviceName; Wait-ServiceState 'Stopped' }
            $service.Dispose()
            $serviceSid = [Security.Principal.NTAccount]::new("NT SERVICE\$serviceName").Translate([Security.Principal.SecurityIdentifier])
            if (Get-Command Remove-LocalGroupMember -ErrorAction SilentlyContinue) {
                Remove-LocalGroupMember -SID $readersSid -Member $serviceSid -ErrorAction SilentlyContinue
            }
            Invoke-ServiceControl @('delete', $serviceName)
        }
        if (Test-Path -LiteralPath $target -PathType Leaf) {
            Assert-PrivateDirectory $program
            Remove-Item -LiteralPath $target
        }
        Write-Output "KellaAgent removed. Configuration and state are preserved under $data."
    }
}
