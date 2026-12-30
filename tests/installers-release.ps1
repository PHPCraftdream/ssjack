# Installs the files of a release that is not published yet. Only the download
# is replaced: the HTTP client takes the files from a folder.
param(
    [Parameter(Mandatory = $true)][string]$Assets,
    [Parameter(Mandatory = $true)][string]$Tag,
    [Parameter(Mandatory = $true)][string]$Commit,
    [Parameter(Mandatory = $true)][string]$Target
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Assets = (Resolve-Path -LiteralPath $Assets).ProviderPath
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('ssjack-release-test-' + [Guid]::NewGuid().ToString('N'))
$release = [pscustomobject]@{ Assets = $Assets; Tag = $Tag }

function Get-ReleaseReply([uri]$Uri, $Release) {
    $downloads = "https://github.com/PHPCraftdream/ssjack/releases/download/$($Release.Tag)/"
    if ($Uri.AbsoluteUri -ceq 'https://api.github.com/repos/PHPCraftdream/ssjack/releases/latest') {
        $data = [Text.Encoding]::UTF8.GetBytes((@{ tag_name = $Release.Tag } | ConvertTo-Json))
    } elseif ($Uri.AbsoluteUri.StartsWith($downloads, [StringComparison]::Ordinal)) {
        $data = [IO.File]::ReadAllBytes((Join-Path $Release.Assets $Uri.AbsoluteUri.Substring($downloads.Length)))
    } else {
        throw "Unexpected address: $Uri"
    }
    $reply = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
    $reply.Content = [Net.Http.ByteArrayContent]::new([byte[]]$data)
    return $reply
}

function New-Object {
    [CmdletBinding()]
    param([string]$TypeName, [object[]]$ArgumentList)
    if ($TypeName -cne 'System.Net.Http.HttpClient') {
        return Microsoft.PowerShell.Utility\New-Object @PSBoundParameters
    }
    $mock = [pscustomobject]@{ DefaultRequestHeaders = [Net.Http.HttpRequestMessage]::new().Headers; Release = $release }
    $mock | Add-Member ScriptMethod GetAsync {
        param($Uri, $Completion, $Token)
        $task = [Threading.Tasks.TaskCompletionSource[Net.Http.HttpResponseMessage]]::new()
        $task.SetResult((Get-ReleaseReply $Uri $this.Release))
        return $task.Task
    }
    $mock | Add-Member ScriptMethod Dispose { }
    return $mock
}

try {
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $Assets 'SHA256SUMS'))) {
        $expected, $name = $line -split '\s+\*?', 2
        if ((Get-FileHash -LiteralPath (Join-Path $Assets $name) -Algorithm SHA256).Hash -ne $expected) { throw "Wrong checksum: $name" }
    }
    $root = Split-Path -Parent $PSScriptRoot
    $licenses = "ssjack`nLicense expression: MIT OR Apache-2.0`nChoose either project license; third-party terms remain applicable.`n`n" +
        [IO.File]::ReadAllText((Join-Path $root 'LICENSE-MIT')) + "`n" +
        [IO.File]::ReadAllText((Join-Path $root 'LICENSE-APACHE')) + "`n" +
        [IO.File]::ReadAllText((Join-Path $root 'THIRD_PARTY_NOTICES.md'))
    $installer = Join-Path $Assets 'install.ps1'
    $latest = Join-Path $temporary 'latest'
    $tagged = Join-Path $temporary 'tagged'
    & $installer -InstallDir $latest -NoPathUpdate
    & $installer -Version $Tag -InstallDir $tagged -NoPathUpdate
    foreach ($directory in @($latest, $tagged)) {
        $installed = Join-Path $directory 'ssjack.exe'
        $identity = (& $installed --version) -join "`n"
        if ($LASTEXITCODE -ne 0 -or -not $identity.StartsWith("ssjack $Tag (commit $Commit; $Target; ", [StringComparison]::Ordinal)) {
            throw "Wrong build identity: $identity"
        }
        Write-Host $identity
        # As bytes: PowerShell can decode and split what a program prints.
        $start = [Diagnostics.ProcessStartInfo]::new($installed, '--licenses')
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $process = [Diagnostics.Process]::Start($start)
        $printed = [IO.MemoryStream]::new()
        $process.StandardOutput.BaseStream.CopyTo($printed)
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw "--licenses ended with code $($process.ExitCode)." }
        if ([Text.Encoding]::UTF8.GetString($printed.ToArray()) -cne $licenses) { throw 'The licence text differs from the source.' }
    }
    Write-Host 'The release files install and start on this computer.'
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
