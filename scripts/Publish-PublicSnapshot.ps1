#requires -Version 7.0
[CmdletBinding()]
param([string]$Summary, [switch]$Push, [string]$PublicName, [string]$PublicEmail, [switch]$KeepExport,
    [string]$WorkRoot)
$ErrorActionPreference = 'Stop'

function Invoke-Git([string[]]$Arguments, [int[]]$AllowedExit = @(0)) {
    $result = & git @Arguments 2>$null
    if ($LASTEXITCODE -notin $AllowedExit) { throw "Git operation failed ($($Arguments[0]))." }
    $result
}

function Get-Ref([string]$Ref) {
    Invoke-Git @('rev-parse', '--verify', '--quiet', "$Ref^{commit}") @(0, 1)
}

function Test-Ancestor([string]$Older, [string]$Newer) {
    if (-not $Older -or -not $Newer) { return $false }
    $null = Invoke-Git @('merge-base', '--is-ancestor', $Older, $Newer) @(0, 1)
    $LASTEXITCODE -eq 0
}

function Get-PushDestination([string]$Remote) {
    $urls = @(Invoke-Git @('remote', 'get-url', '--push', '--all', $Remote))
    if ($urls.Count -ne 1) { throw "Expected exactly one push URL for $Remote." }
    $mirror = Invoke-Git @('config', '--type=bool', '--get', "remote.$Remote.mirror") @(0, 1)
    $refspecs = @(Invoke-Git @('config', '--get-all', "remote.$Remote.push") @(0, 1))
    if ($mirror -eq 'true' -or $refspecs.Count) { throw "Remove mirror or default push refspec settings for $Remote." }
    $urls[0]
}

function Format-Destination([string]$Url) {
    $display = ($Url -split '[?#]', 2)[0]
    $display = $display -replace '^([^:]+://)[^/]*@', '$1'
    $display = $display -replace '^[^/@:]+@(?=[^:]+:)', ''
    $display -replace '[\p{C}\p{Zl}\p{Zp}]', ''
}

function Read-RemoteTip([string]$Remote, [string]$Ref, [switch]$Fetch) {
    $advertised = Invoke-Git @('ls-remote', '--exit-code', '--refs', $Remote, $Ref) @(0, 2)
    if ($LASTEXITCODE -eq 2) { return }
    if ($advertised -notmatch '^([a-f0-9]{40}|[a-f0-9]{64})\t') { throw 'Invalid advertised remote tip.' }
    $tip = $Matches[1]
    if ($Fetch) {
        $null = Invoke-Git @('fetch', '--no-tags', '--no-write-fetch-head', '--refmap=', $Remote, $tip)
    }
    $tip
}

function Approve-Push([string]$Destination) {
    if ((Read-Host "Publish to $Destination and back up to origin? Type yes") -cne 'yes') {
        throw 'Publication cancelled.'
    }
}

function Invoke-Push([string]$Remote, [string]$Refspec, [string]$Success, [string]$Failure) {
    $PSNativeCommandUseErrorActionPreference = $false
    $output = & git push --no-follow-tags $Remote $Refspec 2>&1
    if ($LASTEXITCODE -ne 0) {
        foreach ($entry in $output) {
            $line = ([string]$entry) -replace '[\p{C}\p{Zl}\p{Zp}]', ''
            [regex]::Replace($line, '(?i)[a-z][a-z0-9+.-]*://[^\s"''<>]+|[\w.+%-]+@(?:[\w.-]+|\[[\da-f:]+\]):[^\s"''<>]+', {
                param($url)
                Format-Destination $url.Value
            })
        }
        throw $Failure
    }
    Write-Output $Success
}

function Push-Backup([string]$Tip) {
    Invoke-Push origin ("{0}:refs/heads/public" -f $Tip) 'Backup updated' 'Published to GitHub; backup pending'
}

function Invoke-Validation([string[]]$Arguments) {
    & dotnet @Arguments --disable-build-servers
    if ($LASTEXITCODE -ne 0) { throw "Snapshot verification failed during dotnet $($Arguments[0])." }
}

function Update-PublicRef([string]$Tip, [string]$OldTip) {
    $expected = if ($OldTip) { $OldTip } else { '0' * $Tip.Length }
    $null = Invoke-Git @('update-ref', 'refs/heads/public', $Tip, $expected)
}

function Restore-Environment([string]$Name, $Value) {
    if ($null -eq $Value) {
        Remove-Item "Env:$Name" -ErrorAction SilentlyContinue
    } else {
        [Environment]::SetEnvironmentVariable($Name, $Value)
    }
}

function Resolve-WorkRoot([string]$Path, [string]$Repository) {
    if ([string]::IsNullOrWhiteSpace($Path) -or -not [IO.Path]::IsPathFullyQualified($Path)) {
        throw 'Work root must be a non-empty, fully qualified path to an existing directory.'
    }
    $fullPath = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($Path))
    if (-not [IO.Directory]::Exists($fullPath)) {
        throw 'Work root must be an existing directory.'
    }
    $relative = [IO.Path]::GetRelativePath($Repository, $fullPath)
    if ($relative -eq '.' -or ($relative -ne '..' -and -not [IO.Path]::IsPathRooted($relative) -and
        -not $relative.StartsWith('..' + [IO.Path]::DirectorySeparatorChar))) {
        throw 'Choose a work root outside this repository.'
    }
    for ($directory = [IO.DirectoryInfo]::new($fullPath); $directory; $directory = $directory.Parent) {
        if ((Get-Item -LiteralPath $directory.FullName -Force).LinkType -in 'SymbolicLink', 'Junction') {
            throw 'Work root and its ancestors must not be symbolic links or junctions.'
        }
    }
    $fullPath
}

$temporary = $null
$export = $null
$dotnetTemp = $null
$locationPushed = $false
$environmentNames = 'GIT_INDEX_FILE', 'GIT_NO_REPLACE_OBJECTS', 'GIT_AUTHOR_NAME', 'GIT_AUTHOR_EMAIL',
    'GIT_AUTHOR_DATE', 'GIT_COMMITTER_NAME', 'GIT_COMMITTER_EMAIL', 'GIT_COMMITTER_DATE'
$saved = @{}
foreach ($name in $environmentNames) {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
    if ($saved[$name] -ceq '') {
        Write-Output "$name is set to an empty value. Open a new PowerShell window and retry."
        exit 1
    }
}

try {
    $repository = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    if (-not $PSBoundParameters.ContainsKey('WorkRoot')) {
        Push-Location -LiteralPath $repository
        try {
            $WorkRoot = @(Invoke-Git @('config', '--local', '--get', 'public.workRoot') @(0, 1)) -join [Environment]::NewLine
            if ($LASTEXITCODE -eq 1) { $WorkRoot = [IO.Path]::GetTempPath() }
        } finally { Pop-Location }
    }
    $workFolder = Resolve-WorkRoot $WorkRoot $repository
    Write-Output "Work folder: $workFolder"

    $root = Invoke-Git @('rev-parse', '--show-toplevel')
    Push-Location -LiteralPath $root
    $locationPushed = $true
    $env:GIT_NO_REPLACE_OBJECTS = '1'
    if ((Invoke-Git @('symbolic-ref', '--quiet', 'HEAD')) -ne 'refs/heads/main') { throw 'Current branch must be main.' }
    $source = Get-Ref 'refs/heads/main'
    if (@(Invoke-Git @('status', '--porcelain', '--untracked-files=normal')).Count) { throw 'Working tree must be clean.' }
    if ((Invoke-Git @('rev-parse', '--is-shallow-repository')) -ne 'false') { throw 'Publication requires a full clone.' }
    $publicRemote = Invoke-Git @('config', '--get', 'public.remote') @(0, 1)
    if ($publicRemote -and $publicRemote -cne 'github') { throw 'The publisher requires public.remote to be github or unset.' }
    if ((Invoke-Git @('config', '--get', 'core.hooksPath') @(0, 1)) -cne 'scripts/hooks' -or
        -not (Test-Path -LiteralPath 'scripts/hooks/pre-push' -PathType Leaf)) {
        throw 'Install the public push hook before publishing.'
    }

    if (-not $PublicName) { $PublicName = @(Invoke-Git @('config', '--get', 'public.name') @(0, 1)) -join [Environment]::NewLine }
    if (-not $PublicEmail) { $PublicEmail = @(Invoke-Git @('config', '--get', 'public.email') @(0, 1)) -join [Environment]::NewLine }
    if (-not $PublicName.Trim() -or $PublicName -match '[<>\p{C}\p{Zl}\p{Zp}]' -or
        $PublicEmail -notmatch '\A[A-Za-z0-9_.+-]+@users\.noreply\.github\.com\z') {
        throw 'Configure a one-line public name and a GitHub noreply email.'
    }
    if ($Summary.Length -gt 100 -or $Summary -match '[\p{C}\p{Zl}\p{Zp}]') {
        throw 'Summary must be one line, at most 100 characters, without control characters.'
    }

    $old = Get-Ref 'refs/heads/public'
    $confirmed = $false
    if ($Push) {
        $gitHubUrl = Get-PushDestination 'github'
        $originUrl = Get-PushDestination 'origin'
        $destination = Format-Destination $gitHubUrl
        $parent = Read-RemoteTip $gitHubUrl 'refs/heads/main' -Fetch
        $backup = Read-RemoteTip $originUrl 'refs/heads/public' -Fetch
        $privateTip = Read-RemoteTip $originUrl 'refs/heads/main'
        if (-not $parent -and @(Invoke-Git @('ls-remote', '--refs', $gitHubUrl)).Count) {
            throw 'GitHub has refs but no main. Recreate the public repository empty before publishing.'
        }
    } else {
        $null = Invoke-Git @('remote', 'get-url', 'github')
        $privateTip = Read-RemoteTip 'origin' 'refs/heads/main'
        $parent = $old
    }
    if ($source -ne $privateTip) { throw 'Local main must equal the current origin main.' }

    if ($Push) {
        if ($backup -and (-not $parent -or ($backup -ne $parent -and (Test-Ancestor $parent $backup)))) {
            throw 'The private backup is ahead of GitHub. Resolve the remote history before publishing.'
        }
        if ($parent -and (Test-Ancestor $parent $source)) { throw 'Public history contains private commits.' }
        if ($parent -and $parent -ne $backup) {
            # The local public ref is the witness for a pending backup.
            if (-not (Test-Ancestor $parent $old) -or ($backup -and -not (Test-Ancestor $backup $parent))) {
                throw 'GitHub has unknown history. Recreate the public repository empty before publishing.'
            }
            Approve-Push $destination
            $confirmed = $true
            Write-Output 'Resuming backup'
            Push-Backup $parent
        }
        if (-not $parent -and $old) { throw 'GitHub has no main but a local publication exists. Resolve the remote history before publishing.' }
    }

    $runFolder = Join-Path $workFolder ('public-snapshot-' + [guid]::NewGuid().ToString('N'))
    try { $null = New-Item -ItemType Directory -Path $runFolder }
    catch { throw "Could not create the snapshot folder under the work root. $($_.Exception.Message)" }
    $temporary = $runFolder
    $index = Join-Path $temporary 'index'
    $pathspecs = @(foreach ($line in Get-Content -LiteralPath (Join-Path $PSScriptRoot 'public-exclude.txt')) {
        $entry = $line.Trim()
        if (-not $entry -or $entry.StartsWith('#')) { continue }
        if ($entry -match '^(?:/|[a-z]:)|(?:^|/)\.\.?(?:/|$)|[\p{C}\\]' -or -not $entry.TrimEnd('/')) {
            throw 'Invalid path in the snapshot exclusion file.'
        }
        ":(top,literal)$($entry.TrimEnd('/'))"
    })
    try {
        $env:GIT_INDEX_FILE = $index
        $null = Invoke-Git @('read-tree', $source)
        if ($pathspecs.Count) {
            $null = Invoke-Git (@('rm', '-r', '--cached', '--ignore-unmatch', '--') + $pathspecs)
        }
        $tree = Invoke-Git @('write-tree')
    } finally {
        Restore-Environment 'GIT_INDEX_FILE' $saved['GIT_INDEX_FILE']
        foreach ($file in $index, "$index.lock") {
            if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
        }
    }

    $timestamp = [DateTimeOffset]::UtcNow
    $release = 'Release ' + $timestamp.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $message = if ($Summary) { "$release`n`n$Summary" } else { $release }
    & (Join-Path $PSScriptRoot 'Test-PublicSafe.ps1') -Tree $tree -Metadata "$PublicName <$PublicEmail>`n$message"
    if ($LASTEXITCODE -ne 0) { throw 'Snapshot scan failed.' }
    if ($Push -and $parent -and $tree -eq (Invoke-Git @('rev-parse', "$parent^{tree}"))) {
        if ($old -ne $parent) { Update-PublicRef $parent $old }
        Write-Output 'Nothing new to publish'
        exit 0
    }

    $zip = Join-Path $temporary 'snapshot.zip'
    $export = Join-Path $temporary 'export'
    $null = Invoke-Git @('archive', '--format=zip', '--output', $zip, $tree)
    Expand-Archive -LiteralPath $zip -DestinationPath $export
    $dotnetTemp = Join-Path $temporary 'tmp'
    $null = New-Item -ItemType Directory -Path $dotnetTemp
    $tempNames = 'TEMP', 'TMP', 'TMPDIR'
    $savedTemp = @{}
    foreach ($name in $tempNames) { $savedTemp[$name] = [Environment]::GetEnvironmentVariable($name) }
    Push-Location -LiteralPath $export
    try {
        foreach ($name in $tempNames) { [Environment]::SetEnvironmentVariable($name, $dotnetTemp) }
        Invoke-Validation @('restore', 'SecurityAgent.sln')
        Invoke-Validation @('build', 'SecurityAgent.sln', '--configuration', 'Release', '--no-restore')
        Invoke-Validation @('test', 'SecurityAgent.sln', '--configuration', 'Release', '--no-build')
    } finally {
        foreach ($name in $tempNames) { Restore-Environment $name $savedTemp[$name] }
        Pop-Location
    }

    Write-Output $message
    $files = @(Invoke-Git @('ls-tree', '-r', '--name-only', $tree))
    Write-Output "Snapshot files: $($files.Count)"
    if ($parent) { Invoke-Git @('diff', '--shortstat', "$parent^{tree}", $tree) }
    else { $files }
    if (-not $Push) { exit 0 }
    if (-not $confirmed) { Approve-Push $destination }

    $env:GIT_AUTHOR_NAME = $env:GIT_COMMITTER_NAME = $PublicName
    $env:GIT_AUTHOR_EMAIL = $env:GIT_COMMITTER_EMAIL = $PublicEmail
    $env:GIT_AUTHOR_DATE = $env:GIT_COMMITTER_DATE = "$($timestamp.ToUnixTimeSeconds()) +0000"
    $commitArgs = @('commit-tree', '--no-gpg-sign', $tree, '-m', $message)
    if ($parent) { $commitArgs += @('-p', $parent) }
    $oid = Invoke-Git $commitArgs
    $failure = 'GitHub rejected publication. Check the hook and remote main. No force push was attempted.'
    Invoke-Push github ("{0}:refs/heads/main" -f $oid) "GitHub main updated to $($oid.Substring(0, 7))" $failure
    try { Update-PublicRef $oid $old }
    catch { throw 'Published to GitHub; local ref update failed and backup pending. Reconcile refs before retrying.' }
    Push-Backup $oid
    exit 0
} catch {
    Write-Output $_.Exception.Message
    exit 1
} finally {
    foreach ($name in $environmentNames) { Restore-Environment $name $saved[$name] }
    if ($locationPushed) { Pop-Location }
    if ($temporary -and [IO.Directory]::Exists($temporary)) {
        $keepRunExport = $KeepExport -and $export -and [IO.Directory]::Exists($export)
        $cleanupPaths = if ($keepRunExport) { (Join-Path $temporary 'snapshot.zip'), $dotnetTemp }
        else { $temporary }
        $failedPaths = foreach ($path in $cleanupPaths) {
            try {
                if ($path -and (Test-Path -LiteralPath $path -ErrorAction Stop)) {
                    Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
                }
            } catch {
                $path
            }
        }
        if ($failedPaths) {
            Write-Warning "Snapshot cleanup incomplete. Delete manually: '$($failedPaths -join "', '")'." -WarningAction Continue
        }
        if ($keepRunExport) { Write-Host "Export kept at $export" }
    }
}
