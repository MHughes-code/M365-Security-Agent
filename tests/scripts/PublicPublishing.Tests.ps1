BeforeAll {
    $root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
    $scanner = Join-Path $root 'scripts/Test-PublicSafe.ps1'
    $rules = Join-Path $TestDrive 'synthetic-rules.txt'
    $allow = Join-Path $TestDrive 'allow.txt'
    Set-Content $rules -Value @('ZQW', 'prefix:ZXDEVICE', 're:fixture-[0-9]+')
    Set-Content $allow -Value '# No GUID exceptions by default'
    function Invoke-Scan([string]$Directory, [switch]$Show) {
        $output = & $scanner -Path $Directory -DenylistPath $rules -AllowlistPath $allow -ShowMatches:$Show
        [pscustomobject]@{ Code = $LASTEXITCODE; Output = ($output -join [Environment]::NewLine) }
    }
    function Run-Git([string[]]$Arguments) {
        $result = & git @Arguments 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($result -join [Environment]::NewLine) }
        $result
    }
    function New-Repository {
        $base = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $repo = New-Item -ItemType Directory -Path (Join-Path $base 'repo') -Force
        $private = Join-Path $base 'private.git'
        $public = Join-Path $base 'public.git'
        $fakeBin = New-Item -ItemType Directory -Path (Join-Path $base 'fake bin')
        $temp = New-Item -ItemType Directory -Path (Join-Path $base 'temporary')
        $null = Run-Git @('init', '--bare', $private)
        $null = Run-Git @('init', '--bare', $public)
        $null = Run-Git @('-C', $repo.FullName, 'init', '-b', 'main')
        foreach ($pair in @(
            @{ Key = 'user.name'; Value = 'Fixture Author' },
            @{ Key = 'user.email'; Value = 'fixture@example.org' },
            @{ Key = 'public.name'; Value = 'Public Fixture' },
            @{ Key = 'public.email'; Value = ('fixture' + '@users.noreply.github.com') },
            @{ Key = 'public.denylistPath'; Value = $rules }
        )) {
            $null = Run-Git @('-C', $repo.FullName, 'config', $pair.Key, $pair.Value)
        }
        Copy-Item (Join-Path $root 'scripts') $repo.FullName -Recurse
        Copy-Item (Join-Path $root '.gitattributes') $repo.FullName
        Set-Content (Join-Path $repo.FullName 'SecurityAgent.sln') 'Fixture solution'
        if ($IsWindows) {
            Set-Content (Join-Path $fakeBin.FullName 'dotnet.cmd') @(
                '@echo off', 'if exist docs\tasks exit /b 9',
                'if not "%2"=="SecurityAgent.sln" exit /b 10', 'exit /b 0'
            )
        } else {
            $stub = Join-Path $fakeBin.FullName 'dotnet'
            Set-Content $stub @('#!/bin/sh', 'test ! -e docs/tasks && test "$2" = SecurityAgent.sln')
            & chmod +x -- $stub
            if ($LASTEXITCODE -ne 0) { throw 'Could not prepare dotnet test double.' }
        }
        $null = Run-Git @('-C', $repo.FullName, 'add', '--all')
        $null = Run-Git @('-C', $repo.FullName, 'update-index', '--chmod=+x', 'scripts/hooks/pre-push')
        $null = Run-Git @('-C', $repo.FullName, 'commit', '-m', 'Initial private fixture')
        $null = Run-Git @('-C', $repo.FullName, 'remote', 'add', 'origin', $private)
        $null = Run-Git @('-C', $repo.FullName, 'remote', 'add', 'github', $public)
        $null = Run-Git @('-C', $repo.FullName, 'push', 'origin', 'main')
        Push-Location $repo.FullName
        try { & ./scripts/Install-GitHooks.ps1 }
        finally { Pop-Location }
        [pscustomobject]@{ Path = $repo.FullName; Public = $public; Private = $private; Bin = $fakeBin.FullName; Temp = $temp.FullName }
    }
    function Invoke-Publisher($Fixture, [string[]]$Arguments, [switch]$InProcess) {
        $savedPath = $env:PATH
        $savedTemp = $env:TEMP
        $savedTmp = $env:TMP
        $savedTmpDir = $env:TMPDIR
        Push-Location $Fixture.Path
        try {
            $env:PATH = $Fixture.Bin + [IO.Path]::PathSeparator + $savedPath
            $env:TEMP = $env:TMP = $env:TMPDIR = $Fixture.Temp
            $output = if ($InProcess) {
                & ./scripts/Publish-PublicSnapshot.ps1 @Arguments
            } else {
                'yes' | & pwsh -NoProfile -File scripts/Publish-PublicSnapshot.ps1 @Arguments
            }
            [pscustomobject]@{ Code = $LASTEXITCODE; Output = ($output -join [Environment]::NewLine) }
        } finally {
            $env:PATH = $savedPath
            $env:TEMP = $savedTemp
            $env:TMP = $savedTmp
            $env:TMPDIR = $savedTmpDir
            Pop-Location
        }
    }
}

Describe 'Public content scanner' {
    BeforeEach {
        $candidate = (New-Item -ItemType Directory -Path (Join-Path $TestDrive ([guid]::NewGuid()))).FullName
    }
    It 'matches whole words and prefixes at letter or digit boundaries, and sanitizes paths' {
        Set-Content (Join-Path $candidate 'ZQW_x.txt') 'AZQWX zqWA'
        Set-Content (Join-Path $candidate 'contents.txt') 'ZXDEVICE15 fixture-14'
        $result = Invoke-Scan $candidate
        $result.Code | Should -Be 1
        $result.Output | Should -Match '\*\*\*_x\.txt:0'
        $result.Output | Should -Match 'denylist regex'
        $result.Output | Should -Not -Match 'ZQW|ZXDEVICE|fixture-14'
        ((Invoke-Scan $candidate -Show).Output) | Should -Match '\[ZQW\]'
    }
    It 'accepts safe references and scans UTF-16 content' {
        Set-Content (Join-Path $candidate 'safe.txt') -Value @('longZQWterm', '@params', 'mail@example.net', ('Pass' + 'word=<placeholder>'), 'token = reference') -Encoding Unicode
        (Invoke-Scan $candidate).Code | Should -Be 0
        Add-Content (Join-Path $candidate 'safe.txt') 'ZQW' -Encoding Unicode
        (Invoke-Scan $candidate).Output | Should -Match 'safe.txt:6: denylist term'
    }
    It 'reports secret-shaped values without exposing them' {
        $file = Join-Path $candidate 'sample.txt'
        Set-Content $file @(
            ('Account' + 'Key=' + ('A' * 44)),
            ('https://storage.example.net/?sv=version&sig=' + ('x' * 20)),
            ('-----BEGIN ' + 'PRIVATE KEY-----'),
            ('ey' + 'J' + ('x' * 9) + '.' + ('x' * 11) + '.' + ('x' * 11)),
            ('https://worker.example.net/api/job?code=' + ('x' * 20)),
            ('gh' + 'p_' + ('Z' * 25)),
            ('Pass' + 'word=' + '"' + 'synthetic password value' + '"')
        )
        $result = Invoke-Scan $candidate
        $result.Code | Should -Be 1
        foreach ($rule in 'storage account key', 'shared access signature', 'private key', 'JWT', 'function key', 'GitHub token', 'credential setting') {
            $result.Output | Should -Match $rule
        }
        $result.Output | Should -Not -Match 'synthetic password value'
    }
    It 'scopes GUID exceptions and rejects unapproved email and files' {
        $id = [guid]::NewGuid().ToString()
        $fixtureAllow = Join-Path $TestDrive 'scoped.txt'
        Set-Content $fixtureAllow "$id safe.txt # synthetic fixture"
        Set-Content (Join-Path $candidate 'safe.txt') $id
        Set-Content (Join-Path $candidate 'unsafe.txt') @($id, ('mail' + '@example.invalid'))
        Set-Content (Join-Path $candidate '.env.fixture') 'placeholder'
        [IO.File]::WriteAllBytes((Join-Path $candidate 'binary.dat'), [byte[]]@(0, 255))
        $output = & $scanner -Path $candidate -DenylistPath $rules -AllowlistPath $fixtureAllow
        $LASTEXITCODE | Should -Be 1
        ($output -join ' ') | Should -Match 'unsafe\.txt:1: unapproved GUID'
        ($output -join ' ') | Should -Match 'unsafe\.txt:2: unapproved email'
        ($output -join ' ') | Should -Match 'forbidden path'
        ($output -join ' ') | Should -Match 'unexpected binary'
    }
    It 'rejects PNG metadata at an otherwise approved icon path' {
        $iconDir = New-Item -ItemType Directory -Path (Join-Path $candidate 'teams-app')
        $bytes = [IO.File]::ReadAllBytes((Join-Path $root 'teams-app/color.png'))
        $icon = Join-Path $iconDir.FullName 'color.png'
        [IO.File]::WriteAllBytes($icon, $bytes)
        (Invoke-Scan $candidate).Code | Should -Be 0
        $metadata = [byte[]]@(0, 0, 0, 0, 116, 69, 88, 116, 0, 0, 0, 0)
        [IO.File]::WriteAllBytes($icon, $bytes[0..7] + $metadata + $bytes[8..($bytes.Length - 1)])
        (Invoke-Scan $candidate).Output | Should -Match 'PNG metadata'
    }
    It 'fails closed for missing, empty and malformed rules' {
        $invalid = Join-Path $TestDrive 'invalid.txt'
        & $scanner -Path $candidate -DenylistPath $invalid -AllowlistPath $allow | Out-Null
        $LASTEXITCODE | Should -Be 2
        Set-Content $invalid '# no rules'
        & $scanner -Path $candidate -DenylistPath $invalid -AllowlistPath $allow | Out-Null
        $LASTEXITCODE | Should -Be 2
        Set-Content $invalid 're:(fixture-invalid'
        $output = & $scanner -Path $candidate -DenylistPath $invalid -AllowlistPath $allow
        $LASTEXITCODE | Should -Be 2
        $output | Should -Be 'Invalid denylist entry on line 1.'
    }
    It 'scans multiple committed trees and their metadata' {
        $null = Run-Git @('-C', $candidate, 'init', '-b', 'main')
        $null = Run-Git @('-C', $candidate, 'config', 'user.name', 'Fixture')
        $null = Run-Git @('-C', $candidate, 'config', 'user.email', 'fixture@example.net')
        Set-Content (Join-Path $candidate 'finding.txt') 'ZQW'
        $null = Run-Git @('-C', $candidate, 'add', 'finding.txt')
        $null = Run-Git @('-C', $candidate, 'commit', '-m', 'fixture-14')
        $first = Run-Git @('-C', $candidate, 'rev-parse', 'HEAD')
        Set-Content (Join-Path $candidate 'finding.txt') 'clean'
        $null = Run-Git @('-C', $candidate, 'commit', '-am', 'Clean')
        Push-Location $candidate
        try {
            $output = & $scanner -Commit $first,HEAD -DenylistPath $rules -AllowlistPath $allow
            $LASTEXITCODE | Should -Be 1
            ($output -join ' ') | Should -Match 'finding\.txt:1: denylist term'
            ($output -join ' ') | Should -Match '<commit message>:1: denylist regex'
        } finally { Pop-Location }
    }
}

Describe 'Snapshot publisher and guard' {
    BeforeEach { $repo = New-Repository }
    It 'dry runs without refs, publishes a root without a task directory and publishes one child' {
        $dry = Invoke-Publisher $repo @('-Summary', 'Dry run')
        $dry.Output | Should -Match 'Snapshot files'
        $dry.Code | Should -Be 0
        @(Run-Git @('-C', $repo.Public, 'for-each-ref')).Count | Should -Be 0
        @(Run-Git @('-C', $repo.Path, 'for-each-ref', 'refs/heads/public')).Count | Should -Be 0

        $publish = Invoke-Publisher $repo @('-Push')
        $publish.Code | Should -Be 0
        $first = Run-Git @('-C', $repo.Public, 'rev-parse', 'main')
        $publish.Output | Should -Match "(?m)^GitHub main updated to $($first.Substring(0, 7))\r?$"
        $publish.Output | Should -Match '(?m)^Backup updated\r?$'
        (Run-Git @('-C', $repo.Public, 'rev-list', '--count', 'main')) | Should -Be '1'
        (Run-Git @('-C', $repo.Public, 'show', '-s', '--format=%an', 'main')) | Should -Be 'Public Fixture'
        (Run-Git @('-C', $repo.Private, 'rev-parse', 'public')) | Should -Be $first

        $tasks = New-Item -ItemType Directory -Path (Join-Path $repo.Path 'docs/tasks') -Force
        Set-Content (Join-Path $tasks.FullName 'private.txt') 'ZQW'
        Set-Content (Join-Path $repo.Path 'change.txt') 'Second public snapshot'
        $null = Run-Git @('-C', $repo.Path, 'add', '--all')
        $null = Run-Git @('-C', $repo.Path, 'commit', '-m', 'Update fixture')
        $null = Run-Git @('-C', $repo.Path, 'push', 'origin', 'main')
        (Invoke-Publisher $repo @('-Push')).Code | Should -Be 0
        (Run-Git @('-C', $repo.Public, 'rev-parse', 'main^')) | Should -Be $first
        @(Run-Git @('-C', $repo.Public, 'ls-tree', '-r', '--name-only', 'main', '--', 'docs/tasks')).Count | Should -Be 0
        (Invoke-Publisher $repo @('-Push')).Output | Should -Match 'Nothing new to publish'
    }
    It 'blocks a summary finding, dirty tree, and private branch publication' {
        (Invoke-Publisher $repo @('-Summary', 'ZQW')).Output | Should -Match 'Snapshot scan failed'
        Set-Content (Join-Path $repo.Path 'dirty.txt') 'Untracked'
        (Invoke-Publisher $repo @()).Output | Should -Match 'Working tree must be clean'
        $output = & git -C $repo.Path push github 'main:refs/heads/guard-test' 2>&1
        $LASTEXITCODE | Should -Not -Be 0
        ($output -join ' ') | Should -Match 'Only the public main branch'
        $output = & git -C $repo.Path push github 'refs/heads/main:refs/heads/main' 2>&1
        $LASTEXITCODE | Should -Not -Be 0
        ($output -join ' ') | Should -Match 'exact snapshot object ID'
    }
    It 'rejects public deletions and does not adopt unknown public history' {
        $oid = Run-Git @('-C', $repo.Path, 'rev-parse', 'main')
        # Seed the bare fixture without sending any update through the public hook.
        $null = Run-Git @('-C', $repo.Public, 'fetch', $repo.Path, $oid)
        $null = Run-Git @('-C', $repo.Public, 'update-ref', 'refs/heads/main', $oid)
        $output = & git -C $repo.Path push github ':refs/heads/main' 2>&1
        $LASTEXITCODE | Should -Not -Be 0
        ($output -join ' ') | Should -Match 'deletions are blocked'
        (Invoke-Publisher $repo @('-Push')).Code | Should -Be 1
        (Run-Git @('-C', $repo.Public, 'rev-parse', 'main')) | Should -Be $oid
    }
    It 'resumes a failed backup without making another snapshot commit' {
        $reject = Join-Path $repo.Private 'hooks/update'
        [IO.File]::WriteAllText($reject, "#!/bin/sh`necho 'Backup fixture rejected the update.' >&2`nexit 1`n")
        if (-not $IsWindows) {
            & chmod +x -- $reject
            if ($LASTEXITCODE -ne 0) { throw 'Could not prepare backup rejection.' }
        }
        $failed = Invoke-Publisher $repo @('-Push')
        $failed.Code | Should -Be 1
        $failed.Output | Should -Match '(?s)Backup fixture rejected the update\..*Published to GitHub; backup pending'
        $published = Run-Git @('-C', $repo.Public, 'rev-parse', 'main')
        Remove-Item -LiteralPath $reject
        $retried = Invoke-Publisher $repo @('-Push')
        $retried.Code | Should -Be 0
        $retried.Output | Should -Match 'Resuming backup'
        $retried.Output | Should -Match '(?m)^Backup updated\r?$'
        (Run-Git @('-C', $repo.Private, 'rev-parse', 'public')) | Should -Be $published
        (Run-Git @('-C', $repo.Public, 'rev-parse', 'main')) | Should -Be $published
    }
    It 'prints a GitHub hook rejection with credentials redacted before the failure message' {
        $reject = Join-Path $repo.Public 'hooks/pre-receive'
        $account = 'fixture-user'
        $passHint = 'fixture-pass'
        $queryHint = 'fixture-query'
        $script = @(
            '#!/bin/sh'
            ("echo 'Fixture policy rejected the update for https://{0}:{1}@example.net/repository?auth={2}' >&2" -f $account, $passHint, $queryHint)
            ("echo 'Check {0}@example.net:repository' >&2" -f $account)
            ("echo 'Query-only endpoint https://example.net?auth={0}@example.org' >&2" -f $queryHint)
            'exit 1'
        )
        [IO.File]::WriteAllText($reject, ($script -join "`n") + "`n")
        if (-not $IsWindows) {
            & chmod +x -- $reject
            if ($LASTEXITCODE -ne 0) { throw 'Could not prepare GitHub rejection.' }
        }

        $result = Invoke-Publisher $repo @('-Push')
        $result.Code | Should -Be 1
        $result.Output | Should -Match '(?s)Fixture policy rejected the update for https://example\.net/repository.*GitHub rejected publication'
        $result.Output | Should -Match 'Check example\.net:repository'
        $result.Output | Should -Match '(?m)Query-only endpoint https://example\.net\s*$'
        $result.Output | Should -Not -Match "$account|$passHint|$queryHint"
        $result.Output | Should -Not -Match 'GitHub main updated to|Backup updated'
    }
    It 'blocks unsafe earlier snapshots and rejects tags in a multi-ref push' {
        $tree = Run-Git @('-C', $repo.Path, 'rev-parse', 'main^{tree}')
        $unsafe = Run-Git @('-C', $repo.Path, 'commit-tree', $tree, '-m', 'ZQW')
        $tip = Run-Git @('-C', $repo.Path, 'commit-tree', $tree, '-p', $unsafe, '-m', 'Clean tip')
        $output = & git -C $repo.Path push github ("${tip}:refs/heads/main") 2>&1
        $LASTEXITCODE | Should -Not -Be 0
        ($output -join ' ') | Should -Match 'commit message.*denylist term'
        $clean = Run-Git @('-C', $repo.Path, 'commit-tree', $tree, '-m', 'Clean root')
        $null = Run-Git @('-C', $repo.Path, 'tag', 'fixture-tag', $clean)
        $output = & git -C $repo.Path push github ("${clean}:refs/heads/main") 'refs/tags/fixture-tag:refs/tags/fixture-tag' 2>&1
        $LASTEXITCODE | Should -Not -Be 0
        ($output -join ' ') | Should -Match 'Only the public main branch'
        @(Run-Git @('-C', $repo.Public, 'for-each-ref')).Count | Should -Be 0
    }
}

Describe 'Snapshot publisher environment in the caller' {
    BeforeAll {
        $gitEnvironment = 'GIT_INDEX_FILE', 'GIT_NO_REPLACE_OBJECTS', 'GIT_AUTHOR_NAME', 'GIT_AUTHOR_EMAIL',
            'GIT_AUTHOR_DATE', 'GIT_COMMITTER_NAME', 'GIT_COMMITTER_EMAIL', 'GIT_COMMITTER_DATE'

        function Assert-CleanPublisherEnvironment($Fixture) {
            foreach ($name in $gitEnvironment) {
                Test-Path "Env:$name" | Should -BeFalse -Because "$name should be absent after publication"
            }
            @(Run-Git @('-C', $Fixture.Path, 'status', '--porcelain')).Count | Should -Be 0
            Test-Path -LiteralPath (Join-Path $Fixture.Path '.lock') | Should -BeFalse
        }
    }
    BeforeEach { $repo = New-Repository }

    It 'removes temporary Git environment values after a dry run in the same session' {
        (Invoke-Publisher $repo @() -InProcess).Code | Should -Be 0
        Assert-CleanPublisherEnvironment $repo
    }

    It 'removes temporary Git environment values after dotnet fails in the same session' {
        if ($IsWindows) {
            Set-Content (Join-Path $repo.Bin 'dotnet.cmd') @('@echo off', 'exit /b 1')
        } else {
            Set-Content (Join-Path $repo.Bin 'dotnet') @('#!/bin/sh', 'exit 1')
        }
        $result = Invoke-Publisher $repo @() -InProcess
        $result.Code | Should -Be 1
        $result.Output | Should -Match 'Snapshot verification failed during dotnet restore'
        Assert-CleanPublisherEnvironment $repo
    }

    It 'restores a pre-set Git index path unchanged' {
        $callerIndex = Join-Path $repo.Temp 'caller index'
        Copy-Item -LiteralPath (Join-Path $repo.Path '.git/index') -Destination $callerIndex
        try {
            $env:GIT_INDEX_FILE = $callerIndex
            (Invoke-Publisher $repo @() -InProcess).Code | Should -Be 0
            $env:GIT_INDEX_FILE | Should -BeExactly $callerIndex
        } finally {
            Remove-Item Env:GIT_INDEX_FILE -ErrorAction SilentlyContinue
        }
        Assert-CleanPublisherEnvironment $repo
    }

    It 'rejects each empty saved variable before running Git' -Skip:([Environment]::Version.Major -lt 9) {
        foreach ($name in $gitEnvironment) {
            try {
                [Environment]::SetEnvironmentVariable($name, '')
                $result = Invoke-Publisher $repo @() -InProcess
                $result.Code | Should -Be 1
                $result.Output | Should -Be "$name is set to an empty value. Open a new PowerShell window and retry."
                Test-Path "Env:$name" | Should -BeTrue
            } finally {
                Remove-Item "Env:$name" -ErrorAction SilentlyContinue
            }
        }
        Assert-CleanPublisherEnvironment $repo
    }
}

Describe 'Snapshot publisher work root' {
    BeforeAll {
        function Get-TempState {
            @{
                TEMP = [Environment]::GetEnvironmentVariable('TEMP')
                TMP = [Environment]::GetEnvironmentVariable('TMP')
                TMPDIR = [Environment]::GetEnvironmentVariable('TMPDIR')
            }
        }

        function Invoke-WorkRootPublisher($Fixture, [hashtable]$Parameters, [string]$FailOn, [string]$CallerIndex,
            [switch]$LockCleanup) {
            $nativeGit = (Get-Command git -CommandType Application | Select-Object -First 1).Source
            $stub = Join-Path $Fixture.Bin $(if ($IsWindows) { 'dotnet.cmd' } else { 'dotnet' })
            $gitCalls = [Collections.Generic.List[object]]::new()
            $dotnetCalls = [Collections.Generic.List[object]]::new()
            $locks = [Collections.Generic.List[IO.FileStream]]::new()
            $previous = Get-TempState
            $previousIndex = [Environment]::GetEnvironmentVariable('GIT_INDEX_FILE')

            function git {
                $gitCalls.Add(@{ Command = $args -join ' '; Temp = Get-TempState })
                & $nativeGit @args
            }

            function dotnet {
                $dotnetCalls.Add(@{
                    Command = $args[0]
                    Arguments = @($args)
                    Temp = Get-TempState
                    WorkingDirectory = (Get-Location).Path
                    TempExists = [IO.Directory]::Exists($env:TEMP)
                    Index = [Environment]::GetEnvironmentVariable('GIT_INDEX_FILE')
                })
                if ($LockCleanup -and $args[0] -eq 'test') {
                    $locks.Add([IO.File]::Create((Join-Path $env:TEMP 'locked.tmp')))
                    if ($Parameters.KeepExport) {
                        $zipPath = Join-Path (Split-Path -Parent $env:TEMP) 'snapshot.zip'
                        $locks.Add([IO.File]::Open($zipPath, 'Open', 'Read', 'None'))
                    }
                }
                if ($args[0] -eq $FailOn) { $global:LASTEXITCODE = 11 }
                else { & $stub @args }
            }

            Push-Location -LiteralPath $Fixture.Path
            try {
                $env:TEMP = $env:TMPDIR = $Fixture.Temp
                Remove-Item Env:TMP -ErrorAction SilentlyContinue
                if ($CallerIndex) { $env:GIT_INDEX_FILE = $CallerIndex }
                $before = Get-TempState
                $fallback = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath())
                $output = & ./scripts/Publish-PublicSnapshot.ps1 @Parameters 3>&1
                @{
                    Code = $LASTEXITCODE
                    Output = $output -join [Environment]::NewLine
                    Warnings = @($output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                    Git = $gitCalls.ToArray()
                    Dotnet = $dotnetCalls.ToArray()
                    Before = $before
                    After = Get-TempState
                    Index = [Environment]::GetEnvironmentVariable('GIT_INDEX_FILE')
                    Fallback = $fallback
                }
            } finally {
                foreach ($lock in $locks) { $lock.Dispose() }
                foreach ($name in $previous.Keys) { Set-Item "Env:$name" -Value $previous[$name] }
                Set-Item Env:GIT_INDEX_FILE -Value $previousIndex
                Pop-Location
            }
        }

        function Assert-TempState($Actual, $Expected) {
            foreach ($name in 'TEMP', 'TMP', 'TMPDIR') {
                if ($null -eq $Expected[$name]) { ($null -eq $Actual[$name]) | Should -BeTrue }
                else { $Actual[$name] | Should -BeExactly $Expected[$name] }
            }
        }
    }

    BeforeEach { $repo = New-Repository }

    It 'rejects an invalid explicit work root before invoking git' {
        $inside = New-Item -ItemType Directory -Path (Join-Path $repo.Path 'work')
        $file = New-Item -ItemType File -Path (Join-Path $repo.Temp 'file')
        $invalid = @('', 'relative', (Join-Path $repo.Temp 'missing'), $file.FullName, $repo.Path, $inside.FullName)
        if ($IsWindows) { $invalid += 'C:drive-relative', '\current-drive' }
        foreach ($path in $invalid) {
            $result = Invoke-WorkRootPublisher $repo @{ WorkRoot = $path }
            $result.Code | Should -Be 1 -Because "path [$path] returned [$($result.Output)]"
            $result.Output | Should -Match 'work root'
            $result.Git.Count | Should -Be 0
            $result.Dotnet.Count | Should -Be 0
        }
    }

    It 'rejects a link and an existing directory beneath it before invoking git' {
        $target = New-Item -ItemType Directory -Path (Join-Path $repo.Temp 'target')
        $null = New-Item -ItemType Directory -Path (Join-Path $target.FullName 'child')
        $aliasPath = Join-Path $repo.Temp 'alias'
        try {
            $linkType = if ($IsWindows) { 'Junction' } else { 'SymbolicLink' }
            $null = New-Item -ItemType $linkType -Path $aliasPath -Target $target.FullName -ErrorAction Stop
        } catch {
            Set-ItResult -Skipped -Because 'this host cannot create the fixture link'
            return
        }
        foreach ($path in $aliasPath, (Join-Path $aliasPath 'child')) {
            $result = Invoke-WorkRootPublisher $repo @{ WorkRoot = $path }
            $result.Code | Should -Be 1
            $result.Output | Should -Match 'symbolic links or junctions'
            $result.Git.Count | Should -Be 0
        }
    }

    It 'rejects invalid or empty clone-local config after only the config read' {
        foreach ($path in 'relative', '') {
            $null = Run-Git @('-C', $repo.Path, 'config', 'public.workRoot', $path)
            $result = Invoke-WorkRootPublisher $repo @{}
            $result.Code | Should -Be 1
            $result.Output | Should -Match 'fully qualified'
            $result.Git.Count | Should -Be 1
            $result.Git[0].Command | Should -BeExactly 'config --local --get public.workRoot'
        }
    }

    It 'uses a valid clone-local setting or the system temp fallback' {
        $fallback = Invoke-WorkRootPublisher $repo @{}
        $fallback.Code | Should -Be 0
        $fallback.Output.Split([Environment]::NewLine) | Should -Contain "Work folder: $($fallback.Fallback)"
        $fallback.Git[0].Command | Should -BeExactly 'config --local --get public.workRoot'

        $work = New-Item -ItemType Directory -Path (Join-Path $repo.Temp 'configured work')
        $null = Run-Git @('-C', $repo.Path, 'config', 'public.workRoot', $work.FullName)
        $configured = Invoke-WorkRootPublisher $repo @{}
        $configured.Code | Should -Be 0
        $configured.Output.Split([Environment]::NewLine) | Should -Contain "Work folder: $($work.FullName)"
        $configured.Git[0].Command | Should -BeExactly 'config --local --get public.workRoot'
    }

    It 'uses a same-prefix sibling with spaces before reading invalid config and restores the caller state' {
        $null = Run-Git @('-C', $repo.Path, 'config', 'public.workRoot', 'relative')
        $work = New-Item -ItemType Directory -Path "$($repo.Path) work"
        $callerIndex = Join-Path $repo.Temp 'caller index'
        Copy-Item -LiteralPath (Join-Path $repo.Path '.git/index') -Destination $callerIndex

        $result = Invoke-WorkRootPublisher $repo @{ WorkRoot = $work.FullName } -CallerIndex $callerIndex
        $result.Code | Should -Be 0
        @($result.Output -split '\r?\n' | Where-Object { $_ -like 'Work folder:*' }).Count | Should -Be 1
        $result.Output.Split([Environment]::NewLine) | Should -Contain "Work folder: $($work.FullName)"
        @($result.Git | Where-Object { $_.Command -like '*public.workRoot*' }).Count | Should -Be 0
        ($result.Dotnet.Command -join ',') | Should -BeExactly 'restore,build,test'
        foreach ($call in $result.Dotnet) {
            $call.Arguments | Should -Contain '--disable-build-servers'
            $runFolder = Split-Path -Parent $call.WorkingDirectory
            (Split-Path -Parent $runFolder) | Should -BeExactly $work.FullName
            (Split-Path -Leaf $runFolder) | Should -Match '^public-snapshot-[0-9a-f]{32}$'
            (Split-Path -Leaf $call.WorkingDirectory) | Should -BeExactly 'export'
            $tempFolder = Join-Path $runFolder 'tmp'
            Assert-TempState $call.Temp @{ TEMP = $tempFolder; TMP = $tempFolder; TMPDIR = $tempFolder }
            $call.TempExists | Should -BeTrue
            $call.Index | Should -BeExactly $callerIndex
        }
        $result.Index | Should -BeExactly $callerIndex
        Assert-TempState $result.After $result.Before
        $result.Git[-1].Command | Should -BeLike 'ls-tree *'
        Assert-TempState $result.Git[-1].Temp $result.Before
        @(Get-ChildItem -LiteralPath $work.FullName -Force).Count | Should -Be 0
    }

    It 'reports locked cleanup paths once with KeepExport=<Keep> and validation failure=<Fail>' -Skip:(-not $IsWindows) -ForEach @(
        @{ Keep = $false; Fail = $false }
        @{ Keep = $true; Fail = $false }
        @{ Keep = $false; Fail = $true }
    ) {
        $failOn = if ($Fail) { 'test' }
        $result = Invoke-WorkRootPublisher $repo @{ WorkRoot = $repo.Temp; KeepExport = $Keep } -FailOn $failOn -LockCleanup
        $result.Code | Should -Be ([int]$Fail)
        if ($Fail) { $result.Output | Should -Match 'Snapshot verification failed during dotnet test' }
        else { $result.Output | Should -Match 'Snapshot files' }

        $result.Warnings.Count | Should -Be 1
        $runFolder = Split-Path -Parent $result.Dotnet[-1].WorkingDirectory
        if ($Keep) {
            $zipPath = Join-Path $runFolder 'snapshot.zip'
            $tempFolder = Join-Path $runFolder 'tmp'
            $result.Warnings[0].Message | Should -BeExactly "Snapshot cleanup incomplete. Delete manually: '$zipPath', '$tempFolder'."
            Test-Path -LiteralPath (Join-Path $runFolder 'export/SecurityAgent.sln') | Should -BeTrue
        } else {
            $result.Warnings[0].Message | Should -BeExactly "Snapshot cleanup incomplete. Delete manually: '$runFolder'."
        }
        Test-Path -LiteralPath (Join-Path $runFolder 'tmp/locked.tmp') | Should -BeTrue
    }

    It 'cleans up with KeepExport=<Keep> and injected test failure=<Fail>' -ForEach @(
        @{ Keep = $false; Fail = $false }
        @{ Keep = $true; Fail = $false }
        @{ Keep = $false; Fail = $true }
        @{ Keep = $true; Fail = $true }
    ) {
        $work = New-Item -ItemType Directory -Path (Join-Path $repo.Temp 'work')
        $unrelated = New-Item -ItemType Directory -Path (Join-Path $work.FullName 'unrelated')
        $parameters = @{ WorkRoot = $work.FullName; KeepExport = $Keep }
        $failOn = if ($Fail) { 'test' }
        $result = Invoke-WorkRootPublisher $repo $parameters -FailOn $failOn
        $result.Code | Should -Be ([int]$Fail)
        if ($Fail) { $result.Output | Should -Match 'Snapshot verification failed during dotnet test' }
        Assert-TempState $result.After $result.Before
        Test-Path -LiteralPath $unrelated.FullName -PathType Container | Should -BeTrue
        $folders = @(Get-ChildItem -LiteralPath $work.FullName -Filter 'public-snapshot-*' -Force)
        $folders.Count | Should -Be ([int]$Keep)
        if ($Keep) {
            @(Get-ChildItem -LiteralPath $folders[0].FullName -Force).Name | Should -Be 'export'
            Test-Path -LiteralPath (Join-Path $folders[0].FullName 'export/SecurityAgent.sln') | Should -BeTrue
        }
    }
}
