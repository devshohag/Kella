#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('Install', 'VerifyRelease', 'Diagnostics', 'Start', 'Stop', 'Restart', 'Update',
        'RollBack', 'Recover', 'DisableUpdates', 'EnableUpdates', 'Uninstall')] [string] $Operation,
    [string] $AgentPath,
    [string] $ConfigPath,
    [string] $ReleaseDirectory,
    [uri] $ReleaseUri,
    [string] $ReleasePublicKey,
    [string] $OpenSslPath,
    [switch] $ReplaceConfig,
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
$previous = Join-Path $program 'kella-agent.previous.exe'
$pending = Join-Path $program 'update.pending'
$disableUpdates = Join-Path $program 'updates.disabled'
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$readersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-573')
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($Operation -notin @('VerifyRelease', 'Diagnostics') -and
    -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the installer from an elevated PowerShell session.'
}

function Get-VerifiedAgent([string] $StagingDirectory) {
    if (-not $ReleasePublicKey) { throw 'Provide the pinned Ed25519 release public key with -ReleasePublicKey.' }
    if ($ReleaseDirectory -and $ReleaseUri) { throw 'Choose a local release or an HTTPS release URL.' }
    if ($ReleaseUri -and ($ReleaseUri.Scheme -ne 'https' -or $ReleaseUri.UserInfo -or $ReleaseUri.Query -or $ReleaseUri.Fragment)) {
        throw 'The release URL must be an HTTPS base URL.'
    }
    if (-not $OpenSslPath) {
        $command = Get-Command openssl.exe -ErrorAction SilentlyContinue
        $OpenSslPath = if ($command) { $command.Source } else { Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe' }
    }
    if (-not (Test-Path -LiteralPath $OpenSslPath -PathType Leaf)) { throw 'OpenSSL 3 is required to verify this release.' }
    if (-not $ReleaseDirectory -and -not $ReleaseUri) { $ReleaseDirectory = $PSScriptRoot }

    function Copy-ReleaseFile([string] $Name) {
        $output = Join-Path $StagingDirectory $Name
        if ($ReleaseUri) {
            Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 120 `
                -Uri ($ReleaseUri.AbsoluteUri.TrimEnd('/') + '/' + $Name) -OutFile $output
        } else {
            Copy-Item -LiteralPath (Join-Path $ReleaseDirectory $Name) -Destination $output
        }
        return $output
    }
    $manifestPath = Copy-ReleaseFile 'release.json'
    $signaturePath = Copy-ReleaseFile 'release.sig'
    & $OpenSslPath pkeyutl -verify -rawin -pubin -inkey $ReleasePublicKey -in $manifestPath -sigfile $signaturePath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Invalid Ed25519 release signature.' }
    $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
    if ($manifest.schema -ne 1 -or $manifest.commandProtocol -ne 2 -or $manifest.configSchema -ne 1 -or
        $manifest.version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$') { throw 'Incompatible release manifest.' }
    if ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') { throw 'This release supports Windows amd64.' }
    $name = 'kella-agent-windows-amd64.exe'
    $expected = $manifest.files.PSObject.Properties[$name]
    if (-not $expected -or $expected.Value -notmatch '^[0-9a-fA-F]{64}$') { throw 'Windows artifact missing from manifest.' }
    $artifact = Copy-ReleaseFile $name
    if ((Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash -ne $expected.Value) { throw 'Windows artifact checksum mismatch.' }
    $reportedVersion = & $artifact --version
    if ($LASTEXITCODE -ne 0 -or $reportedVersion -ne $manifest.version) { throw 'Executable reports an unexpected release version.' }
    return $artifact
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

function Start-HealthyAgent {
    Start-Service -Name $serviceName
    Wait-ServiceState 'Running'
    Start-Sleep -Seconds 3
    if ((Get-Service -Name $serviceName).Status -ne 'Running') { throw 'KellaAgent did not remain healthy.' }
}

function Swap-Agent([string] $Source) {
    Assert-PrivateDirectory $program
    $candidate = Join-Path $program ('kella-swap-' + [Guid]::NewGuid().ToString('N') + '.exe')
    try {
        Copy-Item -LiteralPath $Source -Destination $candidate
        [IO.File]::Replace($candidate, $target, $null)
    } finally {
        if (Test-Path -LiteralPath $candidate) { Remove-Item -LiteralPath $candidate -Force }
    }
}

function Restore-Agent {
    Assert-PrivateDirectory $program
    $backup = Get-Item -LiteralPath $previous
    if ($backup.PSIsContainer -or ($backup.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a regular rollback executable.'
    }
    & $previous --version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'The rollback executable is invalid.' }
    if ((Get-Service -Name $serviceName).Status -ne 'Stopped') { Stop-Service -Name $serviceName; Wait-ServiceState 'Stopped' }
    Swap-Agent $previous
    Start-HealthyAgent
    if (Test-Path -LiteralPath $pending) { Remove-Item -LiteralPath $pending -Force }
}

$staging = $null
$serviceLock = $null
try {
if ($Operation -in @('Update','RollBack','Recover','DisableUpdates','EnableUpdates')) {
    Assert-PrivateDirectory $program
    $lockPath = Join-Path $program 'update.lock'
    if ((Test-Path -LiteralPath $lockPath) -and ((Get-Item -LiteralPath $lockPath).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unsafe update lock.'
    }
    $serviceLock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'Write', 'None')
}
if ($Operation -eq 'Update') {
    if (Test-Path -LiteralPath $pending) { Restore-Agent }
    if (Test-Path -LiteralPath $disableUpdates) { throw 'Kella agent updates are paused.' }
}
if ($Operation -in @('VerifyRelease','Update') -or
    ($Operation -eq 'Install' -and ($ReleaseDirectory -or $ReleaseUri -or $ReleasePublicKey))) {
    if ($AgentPath) { throw 'Choose either an explicitly built local agent or a signed release.' }
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $staging = Join-Path $tempRoot ('kella-release-' + [Guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $staging
    $AgentPath = Get-VerifiedAgent $staging
}
switch ($Operation) {
    VerifyRelease { Write-Output 'Verified the signed Windows release.' }
    Diagnostics {
        & $target --version
        & $target --config $config --validate-config
        if ($LASTEXITCODE -ne 0) { throw 'Agent configuration validation failed.' }
        Get-Service -Name $serviceName | Select-Object Name, Status, StartType
    }
    DisableUpdates {
        if (Test-Path -LiteralPath $disableUpdates) { throw 'Kella agent updates are already paused.' }
        New-Item -ItemType File -Path $disableUpdates | Out-Null
    }
    EnableUpdates {
        if (Test-Path -LiteralPath $disableUpdates) { Remove-Item -LiteralPath $disableUpdates -Force }
    }
    Recover { if (Test-Path -LiteralPath $pending) { Restore-Agent } }
    RollBack { Restore-Agent }
    Update {
        & $AgentPath --config $config --validate-config
        if ($LASTEXITCODE -ne 0) { throw 'The new release cannot load the current configuration.' }
        $installed = & $target --version
        if ($LASTEXITCODE -ne 0) { throw 'The installed executable did not report its version.' }
        $new = & $AgentPath --version
        if ($new -eq $installed) { Start-HealthyAgent; break }
        if ([version]($new -replace '^([0-9]+\.[0-9]+\.[0-9]+).*','$1') -le
            [version]($installed -replace '^([0-9]+\.[0-9]+\.[0-9]+).*','$1')) {
            throw 'Update requires a newer version. Use rollback for the previous executable.'
        }
        foreach ($trustedPath in @($target,$previous,$pending)) {
            if ((Test-Path -LiteralPath $trustedPath) -and
                ((Get-Item -LiteralPath $trustedPath).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Unexpected link in the installed update paths.'
            }
        }
        Copy-Item -LiteralPath $target -Destination $previous -Force
        Set-Content -LiteralPath $pending -Value $installed -Encoding ascii
        try {
            Stop-Service -Name $serviceName
            Wait-ServiceState 'Stopped'
            Swap-Agent $AgentPath
            Start-HealthyAgent
            Remove-Item -LiteralPath $pending -Force
        } catch {
            Restore-Agent
            throw
        }
    }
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
        $keepConfig = (Test-Path -LiteralPath $config) -and -not $ReplaceConfig
        $effectiveConfig = if ($keepConfig) { $config } else { $ConfigPath }
        & $AgentPath --config $effectiveConfig --validate-config
        if ($LASTEXITCODE -ne 0) { throw 'Agent configuration validation failed.' }
        Set-PrivateDirectory $program $null ''
        Set-PrivateDirectory $data $null ''
        Set-PrivateDirectory $state $null ''
        foreach ($destination in @($target, $config)) {
            if ($destination -eq $config -and $keepConfig) { continue }
            if (Test-Path -LiteralPath $destination) {
                $item = Get-Item -LiteralPath $destination -Force
                if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw "Unsafe install destination at $destination"
                }
                Remove-Item -LiteralPath $destination
            }
        }
        Copy-Item -LiteralPath $AgentPath -Destination $target
        if (-not $keepConfig) { Copy-Item -LiteralPath $ConfigPath -Destination $config }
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
} finally {
    if ($serviceLock) { $serviceLock.Dispose() }
    if ($staging -and (Test-Path -LiteralPath $staging -PathType Container)) {
        $finalStaging = (Resolve-Path -LiteralPath $staging).ProviderPath
        if ($finalStaging.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -and
            (Split-Path -Leaf $finalStaging) -match '^kella-release-[0-9a-f]{32}$') {
            Remove-Item -LiteralPath $finalStaging -Recurse -Force
        }
    }
}
