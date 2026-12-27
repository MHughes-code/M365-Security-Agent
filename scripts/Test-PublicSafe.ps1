#requires -Version 7.0
[CmdletBinding(DefaultParameterSetName = 'Commit')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Path')][string]$Path,
    [Parameter(Mandatory, ParameterSetName = 'Commit')][string[]]$Commit,
    [Parameter(Mandatory, ParameterSetName = 'Tree')][string]$Tree,
    [Parameter(ParameterSetName = 'Tree')][string]$Metadata,
    [string]$DenylistPath,
    [string]$AllowlistPath,
    [switch]$ShowMatches
)

$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$regexOptions = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
$timeout = [TimeSpan]::FromSeconds(1)
$guidPattern = '\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b'
$findings = [Collections.Generic.List[string]]::new()

function Start-Git([string[]]$Arguments, [switch]$WriteInput) {
    $info = [Diagnostics.ProcessStartInfo]::new('git')
    $info.WorkingDirectory = (Get-Location).ProviderPath
    $info.Environment['GIT_NO_REPLACE_OBJECTS'] = '1'
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.RedirectStandardInput = $WriteInput
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    [Diagnostics.Process]::Start($info)
}

function Read-Git([string[]]$Arguments) {
    $process = Start-Git $Arguments
    try {
        $err = $process.StandardError.ReadToEndAsync()
        $bytes = [IO.MemoryStream]::new()
        $process.StandardOutput.BaseStream.CopyTo($bytes)
        $process.WaitForExit()
        $null = $err.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) { throw 'Could not read Git data.' }
        $utf8.GetString($bytes.ToArray())
    } finally {
        $process.Dispose()
    }
}

function Add-Finding([string]$Name, [int]$Line, [string]$Rule, [string]$MatchText) {
    foreach ($entry in $terms) {
        try { $Name = $entry.Pattern.Replace($Name, '***') }
        catch [Text.RegularExpressions.RegexMatchTimeoutException] { throw "Denylist match timed out on line $($entry.Line)." }
    }
    $Name = [regex]::Replace($Name, '[\p{C}\p{Zl}\p{Zp}]', '')
    if ($ShowMatches -and $MatchText) {
        $Rule += ' [' + [regex]::Replace($MatchText, '[\p{C}\p{Zl}\p{Zp}]', '') + ']'
    }
    $findings.Add(('{0}:{1}: {2}' -f $Name, $Line, $Rule))
}

function Test-Forbidden([string]$Name) {
    foreach ($part in $Name.Split('/')) {
        if ($part -match '^(?:\.git|local\.settings\.json|\.public-denylist|review|TestResults|bin|obj|\.env(?:\..*)?)$' -or
            $part -match '\.(?:trx|pfx|p12|publishsettings|user)$') { return $true }
    }
    $false
}

function Test-GuidAllowed([string]$Value, [string]$Name) {
    if ($Value -eq [guid]::Empty.ToString()) { return $true }
    foreach ($entry in $allowed[$Value]) {
        if (-not $entry.Glob -or $entry.Glob.IsMatch($Name)) { return $true }
    }
    $false
}

function Scan-Text([string]$Name, [string]$Text, [int]$FirstLine = 1, [switch]$IsMetadata) {
    foreach ($entry in $terms) {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        try {
            foreach ($match in $entry.Pattern.Matches($Text)) {
                if ($watch.Elapsed -gt $timeout) { throw "Denylist match timed out on line $($entry.Line)." }
                $line = $FirstLine + [regex]::Matches($Text.Substring(0, $match.Index), '\n').Count
                if ($entry.IsRegex) { Add-Finding $Name $line 'denylist regex' }
                else { Add-Finding $Name $line 'denylist term' $match.Value }
            }
        } catch [Text.RegularExpressions.RegexMatchTimeoutException] {
            throw "Denylist match timed out on line $($entry.Line)."
        }
    }

    foreach ($match in [regex]::Matches($Text, $guidPattern, $regexOptions)) {
        if (-not (Test-GuidAllowed $match.Value $Name)) {
            Add-Finding $Name ($FirstLine + [regex]::Matches($Text.Substring(0, $match.Index), '\n').Count) 'unapproved GUID'
        }
    }
    foreach ($match in [regex]::Matches($Text, '[\w.+%-]+@(?<domain>(?:[a-z0-9-]+\.)+[a-z0-9-]+)', $regexOptions)) {
        $domain = $match.Groups['domain'].Value
        if ($domain -notin 'example.com', 'example.org', 'example.net' -and
            -not ($IsMetadata -and $domain -eq 'users.noreply.github.com')) {
            Add-Finding $Name ($FirstLine + [regex]::Matches($Text.Substring(0, $match.Index), '\n').Count) 'unapproved email'
        }
    }
    foreach ($rule in $secretPatterns.GetEnumerator()) {
        foreach ($match in $rule.Value.Matches($Text)) {
            if ($rule.Key -eq 'instrumentation key' -and (Test-GuidAllowed $match.Groups['guid'].Value $Name)) { continue }
            if ($rule.Key -eq 'credential setting') {
                $value = $match.Groups['value'].Value.Trim()
                $key = $match.Groups['key'].Value
                if ($key -match '^(?:(?:AgentConfiguration:|config\.)?OpenAiTokenScope|skiptoken)$') { continue }
                if ($value -match '^(?:|<[^<>]+>|none|UseDevelopmentStorage=true|\$?\{?\{[A-Za-z_]\w*\}\}?)$' -or
                    (-not $match.Groups['quote'].Success -and
                        ($value -match '^\$?[a-z_][a-z_0-9.]*(?:\?\.[a-z_][a-z_0-9.]*)?$' -or
                         ($key -match '^(?:input|output|total|cached|reasoning)_?tokens?$' -and $value -match '^\d+$')))) { continue }
            }
            Add-Finding $Name ($FirstLine + [regex]::Matches($Text.Substring(0, $match.Index), '\n').Count) $rule.Key
        }
    }
}

function Scan-Name([string]$Name) {
    Scan-Text $Name $Name 0
    if (Test-Forbidden $Name) {
        Add-Finding $Name 0 'forbidden path'
        return $false
    }
    $true
}

function Scan-Bytes([string]$Name, [byte[]]$Bytes) {
    $isIcon = $Name -cin 'teams-app/color.png', 'teams-app/outline.png'
    if ($isIcon) {
        if ($Bytes.Length -lt 20 -or [Convert]::ToHexString($Bytes, 0, 8) -ne '89504E470D0A1A0A') {
            Add-Finding $Name 0 'invalid PNG'
            return
        }
        $offset = 8
        while ($offset -le $Bytes.Length - 12) {
            $length = [uint32]([uint64]$Bytes[$offset] * 16777216 + [uint64]$Bytes[$offset + 1] * 65536 +
                [uint64]$Bytes[$offset + 2] * 256 + $Bytes[$offset + 3])
            if ($length -gt $Bytes.Length - $offset - 12) { break }
            $type = [Text.Encoding]::ASCII.GetString($Bytes, $offset + 4, 4)
            if ($type -cin 'tEXt', 'iTXt', 'zTXt', 'eXIf') { Add-Finding $Name 0 'PNG metadata' }
            $offset += 12 + [int]$length
            if ($type -ceq 'IEND' -and $length -eq 0 -and $offset -eq $Bytes.Length) { return }
        }
        Add-Finding $Name 0 'invalid PNG'
        return
    }
    try {
        if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 255 -and $Bytes[1] -eq 254) {
            $text = [Text.UnicodeEncoding]::new($false, $true, $true).GetString($Bytes, 2, $Bytes.Length - 2)
        } elseif ($Bytes.Length -ge 2 -and $Bytes[0] -eq 254 -and $Bytes[1] -eq 255) {
            $text = [Text.UnicodeEncoding]::new($true, $true, $true).GetString($Bytes, 2, $Bytes.Length - 2)
        } else { $text = $utf8.GetString($Bytes).TrimStart([char]0xfeff) }
    } catch [Text.DecoderFallbackException] {
        Add-Finding $Name 0 'unexpected binary'
        return
    }
    if ($text -match '[\x00-\x08\x0B\x0C\x0E-\x1F]') {
        Add-Finding $Name 0 'unexpected binary'
    } elseif ($text -match '^version https://git-lfs\.github\.com/spec/v1(?:\r?\n|$)') {
        Add-Finding $Name 1 'Git LFS pointer'
    } else { Scan-Text $Name $text }
}

function Scan-Tree([string]$Revision) {
    $inputTree = Read-Git @('rev-parse', '--verify', '--end-of-options', "$Revision^{tree}")
    $records = (Read-Git @('ls-tree', '-r', '-z', $inputTree.Trim())).Split([char]0, [StringSplitOptions]::RemoveEmptyEntries)
    $process = Start-Git @('cat-file', '--batch') -WriteInput
    try {
        $err = $process.StandardError.ReadToEndAsync()
        $stream = $process.StandardOutput.BaseStream
        foreach ($record in $records) {
            $header, $name = $record -split '\t', 2
            $mode, $kind, $oid = $header -split ' ', 3
            if (-not (Scan-Name $name)) { continue }
            if ($kind -ne 'blob' -or $mode -notin '100644', '100755') {
                Add-Finding $name 0 'unsupported Git entry'
                continue
            }
            if ($name -eq $treeDenylist) { Add-Finding $name 0 'scanner input in candidate'; continue }
            if ($name -eq $treeAllowlist -or $name -ceq 'scripts/public-allowlist.txt') { continue }
            $process.StandardInput.WriteLine($oid)
            $process.StandardInput.Flush()
            $response = [Text.StringBuilder]::new()
            while (($byte = $stream.ReadByte()) -ne 10) {
                if ($byte -lt 0 -or $response.Length -gt 256) { throw 'Invalid Git blob header.' }
                $null = $response.Append([char]$byte)
            }
            $actual, $type, $size = $response.ToString() -split ' ', 3
            if ($actual -ne $oid -or $type -ne 'blob' -or $size -notmatch '^\d+$') { throw 'Could not read Git blob.' }
            $bytes = [byte[]]::new([int]$size)
            $offset = 0
            while ($offset -lt $bytes.Length) {
                $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
                if ($read -eq 0) { throw 'Incomplete Git blob.' }
                $offset += $read
            }
            if ($stream.ReadByte() -ne 10) { throw 'Invalid Git blob framing.' }
            Scan-Bytes $name $bytes
        }
        $process.StandardInput.Close()
        $process.WaitForExit()
        $null = $err.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) { throw 'Could not read Git blobs.' }
    } finally {
        if (-not $process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
}

function Scan-DiskEntry([string]$Root, [string]$Name, [switch]$Ignored) {
    $filePath = [IO.Path]::GetFullPath($Name, $Root)
    if ($Ignored) {
        if (Test-Forbidden $Name) { Add-Finding $Name 0 'forbidden path' }
        return
    }
    if (-not (Scan-Name $Name)) { return }
    if ($filePath -eq $DenylistPath) { Add-Finding $Name 0 'scanner input in candidate'; return }
    if ($filePath -eq $AllowlistPath -or $Name -ceq 'scripts/public-allowlist.txt') { return }
    $parent = [IO.Path]::GetDirectoryName($filePath)
    while ($parent -and $parent -ne $Root) {
        $directory = Get-Item -LiteralPath $parent -Force -ErrorAction SilentlyContinue
        if ($directory -and ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Add-Finding $Name 0 'unsupported filesystem entry'
            return
        }
        $parent = [IO.Path]::GetDirectoryName($parent)
    }
    $item = Get-Item -LiteralPath $filePath -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Add-Finding $Name 0 'unsupported filesystem entry'
        return
    }
    Scan-Bytes $Name ([IO.File]::ReadAllBytes($filePath))
}

try {
    $rootCommand = Get-Command git -ErrorAction SilentlyContinue
    $gitRoot = if ($rootCommand) {
        & git rev-parse --show-toplevel 2>$null
        if ($LASTEXITCODE -ne 0) { $null }
    }
    if (-not $DenylistPath -and $gitRoot) {
        $DenylistPath = & git -C $gitRoot config --get public.denylistPath 2>$null
        if ($LASTEXITCODE -notin 0, 1) { throw 'Could not read denylist configuration.' }
        if ($DenylistPath) { $DenylistPath = [IO.Path]::GetFullPath($DenylistPath, $gitRoot) }
    }
    if (-not $DenylistPath) {
        $DenylistPath = Join-Path ($gitRoot ?? (Split-Path $PSScriptRoot -Parent)) '.public-denylist'
    }
    if (-not $AllowlistPath) { $AllowlistPath = Join-Path $PSScriptRoot 'public-allowlist.txt' }
    $DenylistPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DenylistPath)
    $AllowlistPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($AllowlistPath)
    if ($gitRoot -and $PSCmdlet.ParameterSetName -ne 'Path') {
        $treeDenylist = [IO.Path]::GetRelativePath($gitRoot, $DenylistPath).Replace([IO.Path]::DirectorySeparatorChar, '/')
        $treeAllowlist = [IO.Path]::GetRelativePath($gitRoot, $AllowlistPath).Replace([IO.Path]::DirectorySeparatorChar, '/')
    }
    if (-not [IO.File]::Exists($DenylistPath)) { throw 'Denylist is missing.' }
    if (-not [IO.File]::Exists($AllowlistPath)) { throw 'Allowlist is missing.' }

    $lineNumber = 0
    $terms = @(foreach ($line in [IO.File]::ReadLines($DenylistPath, $utf8)) {
        $lineNumber++
        $term = $line.Trim()
        if (-not $term -or $term.StartsWith('#')) { continue }
        $isRegex = $term.StartsWith('re:', [StringComparison]::OrdinalIgnoreCase)
        $isPrefix = $term.StartsWith('prefix:', [StringComparison]::OrdinalIgnoreCase)
        $pattern = if ($isRegex) { $term.Substring(3) } else {
            if ($isPrefix) { $term = $term.Substring(7) }
            '(?<![\p{L}\p{N}])' + [regex]::Escape($term) + $(if (-not $isPrefix) { '(?![\p{L}\p{N}])' })
        }
        if (-not $term -or -not $pattern) { throw "Empty denylist entry on line $lineNumber." }
        try { $compiled = [regex]::new($pattern, $regexOptions, $timeout) }
        catch { throw "Invalid denylist entry on line $lineNumber." }
        [pscustomobject]@{ Pattern = $compiled; Line = $lineNumber; IsRegex = $isRegex }
    })
    if ($terms.Count -eq 0) { throw 'Denylist is empty.' }

    $allowed = @{}
    $lineNumber = 0
    foreach ($line in [IO.File]::ReadLines($AllowlistPath, $utf8)) {
        $lineNumber++
        $entry = ($line -split '#', 2)[0].Trim()
        if (-not $entry) { continue }
        $id, $glob = $entry -split '\s+', 2
        if ($id -notmatch "^$guidPattern$") { throw "Invalid allowlist GUID on line $lineNumber." }
        $wildcard = if ($glob) { [WildcardPattern]::new($glob, 'CultureInvariant') }
        $allowed[$id] = @($allowed[$id] | Where-Object { $null -ne $_ }) + @{ Glob = $wildcard }
    }

    $rules = [ordered]@{
        'storage account key' = '\bAccountKey\s*=\s*[A-Za-z0-9+/]{40,}={0,2}'
        'shared access signature' = '\?(?=[^\s"''<>#]*[?&]?sv=)(?=[^\s"''<>#]*[?&]?sig=[A-Za-z0-9%_+/-]{20,})[^\s"''<>#]+'
        'private key' = '-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----'
        'JWT' = '\beyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
        'function key' = 'https?://[^\s/"''<>]+/api/[^\s"''<>#]*[?&]code=[A-Za-z0-9%_+/-]{20,}'
        'webhook signature' = 'https?://[^\s/"''<>]*(?:webhook\.office\.com|logic\.azure\.com|powerautomate\.com|powerplatform\.com|office\.com/webhook)[^\s"''<>#]*[?&]sig=[^&#\s"''<>]+'
        'GitHub token' = '\b(?:ghp_|gho_|ghs_|github_pat_)[A-Za-z0-9_]{20,}\b'
        'instrumentation key' = '\bInstrumentationKey\s*[:=]\s*["'']?(?<guid>' + $guidPattern + ')'
        'credential setting' = '(?m)(?:(?:^[ \t]*|[{,][ \t]*)(?<keyquote>["''])(?<key>[\w.:-]*(?:secret|password|apikey|api-key|token)[\w.:-]*)\k<keyquote>[ \t]*:[ \t]*|(?<![\w.?!-])(?<key>[\w.-]*(?:secret|password|apikey|api-key|token)[\w.-]*)[ \t]*=(?!=|>)[ \t]*)(?:(?<quote>["''])(?<value>[^"''\r\n]*)\k<quote>|(?<value>[a-z0-9_$][^ \t\r\n,;{}\[\]"''()]*))'
    }
    $secretPatterns = [ordered]@{}
    foreach ($rule in $rules.GetEnumerator()) { $secretPatterns[$rule.Key] = [regex]::new($rule.Value, $regexOptions, $timeout) }

    switch ($PSCmdlet.ParameterSetName) {
        'Commit' {
            foreach ($revision in ($Commit -split ',')) {
                $oid = (Read-Git @('rev-parse', '--verify', '--end-of-options', "$revision^{commit}")).Trim()
                Scan-Tree $oid
                $raw = Read-Git @('cat-file', 'commit', $oid)
                $header, $message = $raw -split '\r?\n\r?\n', 2
                foreach ($identity in [regex]::Matches($header, '(?m)^(?:author|committer) (.*) \d+ [+-]\d{4}$')) {
                    Scan-Text '<commit identity>' $identity.Groups[1].Value -IsMetadata
                }
                Scan-Text '<commit message>' $message -IsMetadata
            }
        }
        'Tree' {
            Scan-Tree $Tree
            if ($Metadata) { Scan-Text '<commit metadata>' $Metadata -IsMetadata }
        }
        'Path' {
            $root = (Get-Item -LiteralPath $Path -Force).FullName
            $isCheckout = Test-Path -LiteralPath (Join-Path $root '.git')
            if ($isCheckout) {
                $names = Read-Git @('-C', $root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard')
                $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                foreach ($name in $names.Split([char]0, [StringSplitOptions]::RemoveEmptyEntries)) {
                    if ($seen.Add($name)) { Scan-DiskEntry $root $name }
                }
                $ignored = Read-Git @('-C', $root, 'ls-files', '-z', '--others', '--ignored', '--exclude-standard')
                foreach ($name in $ignored.Split([char]0, [StringSplitOptions]::RemoveEmptyEntries)) {
                    if ($seen.Add($name)) { Scan-DiskEntry $root $name -Ignored }
                }
            } else {
                foreach ($item in Get-ChildItem -LiteralPath $root -Force -Recurse) {
                    if ($item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
                    Scan-DiskEntry $root ([IO.Path]::GetRelativePath($root, $item.FullName).Replace([IO.Path]::DirectorySeparatorChar, '/'))
                }
            }
        }
    }
    $findings
    if ($findings.Count) { exit 1 }
    exit 0
} catch {
    if ($_.Exception.Message -match '^(?:Invalid denylist entry|Empty denylist entry|Denylist match timed out|Invalid allowlist GUID) on line \d+\.$|^(?:Denylist is (?:missing|empty)|Allowlist is missing)\.$') {
        Write-Output $_.Exception.Message
    } else { Write-Output 'Public scan could not complete.' }
    exit 2
}
