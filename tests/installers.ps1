param([Parameter(Mandatory = $true)][string]$Fixture)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$installer = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\install.ps1'))
$Fixture = [IO.Path]::GetFullPath($Fixture)
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('ssjack-installer-test-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($temporary) | Out-Null
$fixtureState = [pscustomobject]@{ Mode = 'good'; Requests = 0; Binary = $Fixture }
$env:SSJACK_INSTALL_TEST_MARKER = Join-Path $temporary 'executed'
$originalUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')

function Assert([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Hash([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-FixtureResponse([uri]$Uri, $fixtureState) {
    $fixtureState.Requests++
    if ($fixtureState.Mode -eq 'download-error') { throw 'intentional download failure' }
    $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
    if ($fixtureState.Mode -eq 'redirect-http' -or ($fixtureState.Mode -eq 'redirect-good' -and $Uri.Host -ne 'fixture.invalid')) {
        $reply.StatusCode = [Net.HttpStatusCode]::Found
        $scheme = 'https'
        if ($fixtureState.Mode -eq 'redirect-http') { $scheme = 'http' }
        $reply.Headers.Location = [uri]("${scheme}://fixture.invalid/" + [IO.Path]::GetFileName($Uri.AbsolutePath))
        return $reply
    }
    if ($Uri.AbsolutePath -like '*/releases/latest') {
        $data = [Text.Encoding]::UTF8.GetBytes('{"tag_name":"v0.0.0-test"}')
    } elseif ($Uri.AbsolutePath -like '*/SHA256SUMS') {
        $architecture = $env:PROCESSOR_ARCHITEW6432
        if (-not $architecture) { $architecture = $env:PROCESSOR_ARCHITECTURE }
        switch ($architecture.ToUpperInvariant()) {
            'AMD64' { $arch = 'amd64' }
            'ARM64' { $arch = 'arm64' }
            default { throw 'unsupported test CPU' }
        }
        $value = Hash $fixtureState.Binary
        if ($fixtureState.Mode -eq 'badsum') { $value = '0' * 64 }
        $name = "ssjack_windows_$arch.exe"
        if ($fixtureState.Mode -eq 'missing') { $name = 'other-file' }
        $line = "$value  $name`n"
        if ($fixtureState.Mode -eq 'duplicate') { $line += $line }
        $data = [Text.Encoding]::ASCII.GetBytes($line)
    } else {
        $data = [IO.File]::ReadAllBytes($fixtureState.Binary)
    }
    $reply.Content = [Net.Http.ByteArrayContent]::new([byte[]]$data)
    return $reply
}

function New-Object {
    [CmdletBinding()]
    param([string]$TypeName, [object[]]$ArgumentList)
    if ($TypeName -cne 'System.Net.Http.HttpClient') {
        return Microsoft.PowerShell.Utility\New-Object @PSBoundParameters
    }
    $headers = [Net.Http.HttpRequestMessage]::new().Headers
    $mock = [pscustomobject]@{ DefaultRequestHeaders = $headers; FixtureState = $fixtureState }
    $mock | Add-Member ScriptMethod GetAsync {
        param($Uri, $Completion, $Token)
        $result = Get-FixtureResponse $Uri $this.FixtureState
        $task = [Threading.Tasks.TaskCompletionSource[Net.Http.HttpResponseMessage]]::new()
        $task.SetResult($result)
        return $task.Task
    }
    $mock | Add-Member ScriptMethod Dispose { }
    return $mock
}

function Install([string]$Directory, [switch]$Latest) {
    if ($Latest) {
        & $installer -InstallDir $Directory -NoPathUpdate
    } else {
        & $installer -Version 'v0.0.0-test' -InstallDir $Directory -NoPathUpdate
    }
}

try {
    $fresh = Join-Path $temporary 'fresh install'
    Install $fresh
    $target = Join-Path $fresh 'ssjack.exe'
    Assert ((Hash $target) -eq (Hash $Fixture)) 'Fresh installation hash mismatch.'
    Install $fresh
    Assert (@(Get-ChildItem -LiteralPath $fresh -Filter 'ssjack.previous-*.exe').Count -eq 0) 'Repeat installation created a backup.'

    $update = Join-Path $temporary 'update'
    [IO.Directory]::CreateDirectory($update) | Out-Null
    $target = Join-Path $update 'ssjack.exe'
    [IO.File]::WriteAllText($target, 'previous executable')
    $before = Hash $target
    Install $update
    $backups = @(Get-ChildItem -LiteralPath $update -Filter 'ssjack.previous-*.exe')
    Assert ($backups.Count -eq 0) 'Inactive previous executable was not removed.'
    Assert ((Hash $target) -eq (Hash $Fixture)) 'Update did not install the candidate.'

    foreach ($mode in @('badsum', 'duplicate', 'missing', 'download-error', 'redirect-http')) {
        $destination = Join-Path $temporary $mode
        [IO.Directory]::CreateDirectory($destination) | Out-Null
        $target = Join-Path $destination 'ssjack.exe'
        [IO.File]::WriteAllText($target, 'previous executable')
        $before = Hash $target
        Remove-Item -LiteralPath $env:SSJACK_INSTALL_TEST_MARKER -Force -ErrorAction SilentlyContinue
        $fixtureState.Mode = $mode
        $rejected = $false
        try { Install $destination } catch { $rejected = $true }
        Assert $rejected "Expected failure: $mode"
        Assert ((Hash $target) -eq $before) 'Failed download changed the old executable.'
        Assert (-not (Test-Path -LiteralPath $env:SSJACK_INSTALL_TEST_MARKER)) 'Unverified candidate was executed.'
    }
    $fixtureState.Mode = 'good'
    $rollback = Join-Path $temporary 'rollback'
    [IO.Directory]::CreateDirectory($rollback) | Out-Null
    $target = Join-Path $rollback 'ssjack.exe'
    [IO.File]::WriteAllText($target, 'previous executable')
    $before = Hash $target
    $env:SSJACK_INSTALL_TEST_FAIL_INSTALLED = '1'
    $rejected = $false
    try { Install $rollback } catch { $rejected = $true }
    $env:SSJACK_INSTALL_TEST_FAIL_INSTALLED = $null
    Assert $rejected 'Expected installed-path probe failure.'
    Assert ((Hash $target) -eq $before) 'Rollback did not restore the previous executable.'
    Assert (@(Get-ChildItem -LiteralPath $rollback -Filter 'ssjack.failed-*.exe').Count -eq 1) 'Failed candidate was not retained.'

    $fixtureState.Mode = 'redirect-good'
    Install (Join-Path $temporary 'https-redirect')
    $fixtureState.Mode = 'good'
    $latest = Join-Path $temporary 'latest'
    Install $latest -Latest
    Assert ((Hash (Join-Path $latest 'ssjack.exe')) -eq (Hash $Fixture)) 'Latest release fixture was not installed.'

    $userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($case in @(
            @{ Name = 'private'; Sid = ''; Rights = ''; Warns = $false },
            @{ Name = 'users-read'; Sid = 'S-1-5-32-545'; Rights = 'RX'; Warns = $false },
            @{ Name = 'everyone'; Sid = 'S-1-1-0'; Rights = 'M'; Warns = $true },
            @{ Name = 'users'; Sid = 'S-1-5-32-545'; Rights = 'M'; Warns = $true },
            @{ Name = 'authenticated'; Sid = 'S-1-5-11'; Rights = 'M'; Warns = $true })) {
        $directory = Join-Path $temporary ('acl-' + $case.Name)
        [IO.Directory]::CreateDirectory($directory) | Out-Null
        $grants = @("*${userSid}:(OI)(CI)F")
        if ($case.Sid) { $grants += "*$($case.Sid):(OI)(CI)$($case.Rights)" }
        & icacls.exe $directory /inheritance:r /grant:r $grants | Out-Null
        Assert ($LASTEXITCODE -eq 0) "Could not prepare the ACL fixture: $($case.Name)"
        $output = @(& $installer -Version 'v0.0.0-test' -InstallDir $directory -NoPathUpdate 3>&1)
        $warned = @($output | Where-Object { $_ -is [Management.Automation.WarningRecord] -and $_.Message -like 'Other users can write to *' }).Count -gt 0
        Assert ($warned -eq $case.Warns) "Unexpected shared-write warning result: $($case.Name)"
        Assert ((Hash (Join-Path $directory 'ssjack.exe')) -eq (Hash $Fixture)) "Installation did not proceed: $($case.Name)"
    }

    # Add-UserPath alone, on a key of its own: the user's PATH is not touched.
    $tree = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$null, [ref]$null)
    foreach ($name in @('Test-SameDirectory', 'Add-UserPath')) {
        $definition = $tree.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
        Assert ($null -ne $definition) "The installer has no function $name."
        . ([scriptblock]::Create($definition.Extent.Text))
    }
    $testKey = 'Software\ssjack-installer-test-' + [Guid]::NewGuid().ToString('N')
    $sessionPath = $env:Path
    $raw = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
    $added = Join-Path $env:LOCALAPPDATA 'Programs\ssjack\bin'
    try {
        foreach ($case in @(
                @{ Before = '%SystemRoot%\System32;C:\tools;'; Kind = 'ExpandString'; After = "%SystemRoot%\System32;C:\tools;$added" },
                @{ Before = 'C:\plain'; Kind = 'String'; After = "C:\plain;$added" },
                @{ Before = "C:\tools;$added\"; Kind = 'ExpandString'; After = "C:\tools;$added\" },
                @{ Before = '%LOCALAPPDATA%\Programs\ssjack\bin;C:\tools'; Kind = 'ExpandString'; After = '%LOCALAPPDATA%\Programs\ssjack\bin;C:\tools' },
                @{ Before = $null; Kind = 'ExpandString'; After = $added })) {
            $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($testKey)
            try {
                if ($null -ne $case.Before) { $key.SetValue('Path', $case.Before, [Microsoft.Win32.RegistryValueKind]$case.Kind) }
                foreach ($attempt in 1..2) {
                    Add-UserPath $added $testKey
                    Assert (([string]$key.GetValue('Path', '', $raw)) -ceq $case.After) "PATH after attempt ${attempt}: $($key.GetValue('Path', '', $raw))"
                    Assert ([string]$key.GetValueKind('Path') -eq $case.Kind) "The type of PATH changed: $($case.Before)"
                }
                Assert (@($env:Path -split ';') -contains $added) 'The PATH of this session has no installation directory.'
            } finally {
                $key.Close()
                [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($testKey)
            }
            $env:Path = $sessionPath
        }
    } finally {
        $env:Path = $sessionPath
    }

    $localRequests = $fixtureState.Requests
    & (Join-Path $PSScriptRoot 'installers-local.ps1') -Installer $installer -Fixture $Fixture -Directory $temporary
    Assert ($fixtureState.Requests -eq $localRequests) 'Local candidate tests made network requests.'

    $beforeRequests = $fixtureState.Requests
    $originalArch = $env:PROCESSOR_ARCHITECTURE
    $originalWowArch = $env:PROCESSOR_ARCHITEW6432
    try {
        $env:PROCESSOR_ARCHITECTURE = 'unsupported-test-cpu'
        $env:PROCESSOR_ARCHITEW6432 = $null
        $rejected = $false
        try { Install (Join-Path $temporary 'unsupported') } catch { $rejected = $true }
        Assert $rejected 'Unsupported CPU was accepted.'
        Assert ($fixtureState.Requests -eq $beforeRequests) 'Unsupported CPU triggered a download.'
    } finally {
        $env:PROCESSOR_ARCHITECTURE = $originalArch
        $env:PROCESSOR_ARCHITEW6432 = $originalWowArch
    }
    Assert ([Environment]::GetEnvironmentVariable('Path', 'User') -ceq $originalUserPath) 'Tests changed the persistent user PATH.'
    Write-Host 'Installer tests passed without live downloads or global installation.'
} finally {
    $env:SSJACK_INSTALL_TEST_FAIL_INSTALLED = $null
    $env:SSJACK_INSTALL_TEST_MARKER = $null
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
