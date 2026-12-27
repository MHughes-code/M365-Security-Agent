#Requires -Version 7.0
<#
.SYNOPSIS
Grants a managed identity write access to a single SharePoint site under Sites.Selected.
.DESCRIPTION
Uses Microsoft Graph PowerShell. The delegated session needs admin-consented
Sites.FullControl.All, and the operator needs SharePoint Administrator or higher
and membership in the target site.
.EXAMPLE
./Grant-SiteWriteAccess.ps1 -SiteId $siteId -ManagedIdentityAppId $clientId -DisplayName 'Security agent' -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateNotNullOrWhiteSpace()][string]$SiteId,
    [Parameter(Mandatory)][ValidateScript({ $_ -ne [guid]::Empty })][guid]$ManagedIdentityAppId,
    [Parameter(Mandatory)][ValidateNotNullOrWhiteSpace()][string]$DisplayName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Connect-MgGraph -Scopes Sites.FullControl.All -ContextScope Process -NoWelcome
$permissions = @(Get-MgSitePermission -SiteId $SiteId -All)
$existing = @(foreach ($permission in $permissions) {
    $identities = @($permission.GrantedToIdentitiesV2) + @($permission.GrantedToIdentities)
    foreach ($identity in $identities) {
        if ($null -ne $identity -and $null -ne $identity.Application -and
            $identity.Application.Id -eq [string]$ManagedIdentityAppId) {
            $permission
            break
        }
    }
})
if ($existing.Count -gt 0) {
    foreach ($permission in $existing) {
        $roles = @($permission.Roles)
        if ($roles.Count -ne 1 -or $roles[0] -ne 'write') {
            throw "Site grant has roles '$($roles -join ', ')'. Expected exactly 'write'."
        }
    }
    Write-Output 'Site write access already granted.'
    return
}

if ($PSCmdlet.ShouldProcess($SiteId, "Grant write access to $ManagedIdentityAppId")) {
    $null = New-MgSitePermission -SiteId $SiteId -BodyParameter @{
        roles = @('write')
        grantedToIdentities = @(@{ application = @{ id = [string]$ManagedIdentityAppId; displayName = $DisplayName } })
    }
    Write-Output 'Site write access granted.'
}
