#Requires -Version 7.0
<#
.SYNOPSIS
Grants a managed identity Application Mail.Send on the report mailbox.
.DESCRIPTION
Uses Exchange Online PowerShell with permissions to manage RBAC for Applications.
Microsoft Graph PowerShell with Application.Read.All is used to check for a separate
tenant-wide Mail.Send grant. Such grants are additive and must be addressed separately.
.EXAMPLE
./Set-ReportMailboxSendScope.ps1 -ManagedIdentityAppId $clientId -ManagedIdentityObjectId $principalId -Mailbox $reportMailbox -OutOfScopeMailbox $otherMailbox -ScopeName 'Security agent report mailbox' -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateScript({ $_ -ne [guid]::Empty })][guid]$ManagedIdentityAppId,
    [Parameter(Mandatory)][ValidateScript({ $_ -ne [guid]::Empty })][guid]$ManagedIdentityObjectId,
    [Parameter(Mandatory)][ValidateNotNullOrWhiteSpace()][string]$Mailbox,
    [Parameter(Mandatory)][ValidateNotNullOrWhiteSpace()][string]$OutOfScopeMailbox,
    [Parameter(Mandatory)][ValidateNotNullOrWhiteSpace()][string]$ScopeName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-MailSendGranted($authorization) {
    foreach ($entry in $authorization) {
        if ($entry.InScope -eq $true -and (@($entry.GrantedPermissions) -split '\s*,\s*') -contains 'Mail.Send') {
            return $true
        }
    }
    return $false
}

Connect-MgGraph -Scopes Application.Read.All -ContextScope Process -NoWelcome
$identity = Get-MgServicePrincipal -ServicePrincipalId $ManagedIdentityObjectId
if ($identity.AppId -ne [string]$ManagedIdentityAppId -or $identity.ServicePrincipalType -ne 'ManagedIdentity' -or
    !$identity.AccountEnabled) {
    throw 'The client ID and object ID must identify the same enabled managed identity.'
}
$graph = @(Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'" -All)
if ($graph.Count -ne 1) { throw 'Expected one Microsoft Graph service principal.' }
$mailRoles = @($graph[0].AppRoles | Where-Object {
    $_.Value -eq 'Mail.Send' -and $_.AllowedMemberTypes -contains 'Application'
})
if ($mailRoles.Count -ne 1) { throw 'Expected one Microsoft Graph Mail.Send application role.' }
$graphGrants = @(Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $ManagedIdentityObjectId -All)
if ($graphGrants | Where-Object { $_.ResourceId -eq $graph[0].Id -and $_.AppRoleId -eq $mailRoles[0].Id }) {
    Write-Warning 'The identity has tenant-wide Graph Mail.Send. Exchange RBAC does not restrict that grant.'
}

Connect-ExchangeOnline -ShowBanner:$false
$report = Get-EXOMailbox -Identity $Mailbox
$other = Get-EXOMailbox -Identity $OutOfScopeMailbox
if ($report.PrimarySmtpAddress -eq $other.PrimarySmtpAddress) {
    throw 'Mailbox and OutOfScopeMailbox must resolve to different mailboxes.'
}

$mailboxObjectId = [guid]::Empty
if (![guid]::TryParse($report.ExternalDirectoryObjectId, [ref]$mailboxObjectId) -or
    $mailboxObjectId -eq [guid]::Empty) {
    throw 'The report mailbox has no valid Entra object ID.'
}
$filter = "ExternalDirectoryObjectId -eq '$mailboxObjectId'"
$principals = @(Get-ServicePrincipal | Where-Object {
    $_.AppId -eq [string]$ManagedIdentityAppId -or $_.ObjectId -eq [string]$ManagedIdentityObjectId
})
if ($principals.Count -gt 1 -or ($principals.Count -eq 1 -and
    ($principals[0].AppId -ne [string]$ManagedIdentityAppId -or
     $principals[0].ObjectId -ne [string]$ManagedIdentityObjectId))) {
    throw 'An Exchange service principal already exists with a different client ID or object ID.'
}

$scopes = @(Get-ManagementScope | Where-Object Name -eq $ScopeName)
if ($scopes.Count -gt 1 -or ($scopes.Count -eq 1 -and
    (([string]$scopes[0].RecipientFilter).Trim().TrimStart('(').TrimEnd(')').Trim() -ne $filter -or
     $scopes[0].RecipientRoot -or $scopes[0].Exclusive))) {
    throw "Management scope '$ScopeName' already exists with different restrictions."
}

$role = 'Application Mail.Send'
$null = Get-ManagementRole -Identity $role
$existing = @()
if ($principals.Count -eq 1) {
    $existing = @(Test-ServicePrincipalAuthorization -Identity $ManagedIdentityObjectId |
        Where-Object RoleName -eq $role)
}
if ($existing.Count -gt 1 -or ($existing.Count -eq 1 -and
    ($scopes.Count -ne 1 -or $existing[0].AllowedResourceScope -ne $ScopeName -or
     $existing[0].ScopeType -ne 'CustomRecipientScope'))) {
    throw "The Exchange Mail.Send assignment already exists with a different scope."
}
if ($principals.Count -eq 1) {
    $currentOutside = @(Test-ServicePrincipalAuthorization -Identity $ManagedIdentityObjectId -Resource $other.PrimarySmtpAddress)
    if (Test-MailSendGranted $currentOutside) {
        throw 'Existing Exchange authorization permits Mail.Send for the out-of-scope mailbox.'
    }
}

if ($principals.Count -eq 0) {
    if (!$PSCmdlet.ShouldProcess([string]$ManagedIdentityObjectId, 'Create Exchange service principal')) { return }
    $null = New-ServicePrincipal -AppId $ManagedIdentityAppId -ObjectId $ManagedIdentityObjectId
}
if ($scopes.Count -eq 0) {
    if (!$PSCmdlet.ShouldProcess($ScopeName, 'Create Exchange management scope for the report mailbox')) { return }
    $null = New-ManagementScope -Name $ScopeName -RecipientRestrictionFilter $filter
}
if ($existing.Count -eq 0) {
    if (!$PSCmdlet.ShouldProcess($ScopeName, "Assign $role to $ManagedIdentityObjectId")) { return }
    $null = New-ManagementRoleAssignment -Role $role -App $ManagedIdentityObjectId -CustomResourceScope $ScopeName
}

$inside = @(Test-ServicePrincipalAuthorization -Identity $ManagedIdentityObjectId -Resource $report.PrimarySmtpAddress)
$outside = @(Test-ServicePrincipalAuthorization -Identity $ManagedIdentityObjectId -Resource $other.PrimarySmtpAddress)
[pscustomobject]@{ Mailbox = $report.PrimarySmtpAddress; Authorization = $inside }
[pscustomobject]@{ Mailbox = $other.PrimarySmtpAddress; Authorization = $outside }
if (!($inside | Where-Object { $_.RoleName -eq $role -and $_.InScope -eq $true })) {
    throw 'Exchange authorization does not permit Mail.Send for the report mailbox.'
}
if (Test-MailSendGranted $outside) {
    throw 'Exchange authorization permits Mail.Send for the out-of-scope mailbox.'
}
