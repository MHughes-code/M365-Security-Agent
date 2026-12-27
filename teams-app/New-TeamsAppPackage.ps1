#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateScript({ $_ -ne [guid]::Empty })][guid]$BotId,
    [Parameter(Mandatory)][ValidateScript({ $_ -ne [guid]::Empty })][guid]$AppId,
    [Parameter(Mandatory)][ValidateNotNullOrWhiteSpace()][ValidateLength(1, 30)][string]$AppName,
    [Parameter(Mandatory)][ValidateNotNullOrWhiteSpace()][ValidateLength(1, 32)][string]$DeveloperName,
    [Parameter(Mandatory)][ValidateLength(1, 2048)][string]$DeveloperUrl,
    [Parameter(Mandatory)][ValidateLength(1, 2048)][string]$PrivacyUrl,
    [Parameter(Mandatory)][ValidateLength(1, 2048)][string]$TermsUrl,
    [ValidatePattern('\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\z')]
    [string]$Version = '1.0.0',
    [ValidateNotNullOrWhiteSpace()]
    [string]$OutputDirectory = (Join-Path ([IO.Path]::GetTempPath()) 'security-agent-teams')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

foreach ($value in @($DeveloperUrl, $PrivacyUrl, $TermsUrl)) {
    $uri = $null
    if ($value -match '\s' -or ![uri]::TryCreate($value, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -ne 'https' -or !$uri.Host -or $uri.UserInfo) {
        throw 'DeveloperUrl, PrivacyUrl and TermsUrl must be absolute HTTPS URLs without credentials.'
    }
}

$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'manifest.template.json') -Raw |
    ConvertFrom-Json -AsHashtable
$manifest.bots[0].botId = $BotId.ToString('D')
$manifest.id = $AppId.ToString('D')
$manifest.name.short = $AppName
$manifest.developer.name = $DeveloperName
$manifest.developer.websiteUrl = $DeveloperUrl
$manifest.developer.privacyUrl = $PrivacyUrl
$manifest.developer.termsOfUseUrl = $TermsUrl
$manifest.version = $Version

$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$relative = [IO.Path]::GetRelativePath($repo, $output)
if ($relative -eq '.' -or ($relative -ne '..' -and ![IO.Path]::IsPathRooted($relative) -and
    !$relative.StartsWith('..' + [IO.Path]::DirectorySeparatorChar))) {
    throw 'Choose a package output directory outside this repository.'
}
$null = [IO.Directory]::CreateDirectory($output)
$archive = Join-Path $output "security-agent-$AppId-$Version.zip"
$stage = Join-Path $output ([guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($stage)
$manifestPath = Join-Path $stage 'manifest.json'
try {
    $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath -Encoding utf8
    $files = @($manifestPath, (Join-Path $PSScriptRoot 'color.png'), (Join-Path $PSScriptRoot 'outline.png'))
    Compress-Archive -LiteralPath $files -DestinationPath $archive -Force
    Get-Item -LiteralPath $archive
}
finally {
    if ([IO.File]::Exists($manifestPath)) { [IO.File]::Delete($manifestPath) }
    [IO.Directory]::Delete($stage)
}
