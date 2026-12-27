#Requires -Version 7.0
<#
.SYNOPSIS
Grants missing Microsoft Graph and Defender application roles to a managed identity.
.DESCRIPTION
Uses Microsoft Graph PowerShell. Sign in with a directory role authorized to grant
the requested application roles. Existing assignments are left in place.
.EXAMPLE
./Grant-ManagedIdentityApiPermissions.ps1 -ManagedIdentityObjectId $principalId -GraphPermissions User.Read.All -DefenderPermissions Machine.Read.All -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateScript({ $_ -ne [guid]::Empty })][guid]$ManagedIdentityObjectId,
    [ValidateNotNullOrWhiteSpace()][string[]]$GraphPermissions = @(),
    [ValidateNotNullOrWhiteSpace()][string[]]$DefenderPermissions = @(),
    [switch]$AllowTenantWideMailSend
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($GraphPermissions.Count + $DefenderPermissions.Count -eq 0) {
    throw 'Provide at least one Graph or Defender permission.'
}
if ($GraphPermissions -contains 'Mail.Send' -and !$AllowTenantWideMailSend) {
    throw 'Graph Mail.Send is tenant-wide. Use scoped Exchange RBAC, or pass -AllowTenantWideMailSend explicitly.'
}

Connect-MgGraph -Scopes Application.Read.All, AppRoleAssignment.ReadWrite.All -ContextScope Process -NoWelcome
$identity = Get-MgServicePrincipal -ServicePrincipalId $ManagedIdentityObjectId
if ($identity.ServicePrincipalType -ne 'ManagedIdentity' -or !$identity.AccountEnabled) {
    throw 'ManagedIdentityObjectId must identify an enabled managed identity service principal.'
}

$assignments = @(Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $ManagedIdentityObjectId -All)
$requests = @(
    @{ Name = 'Microsoft Graph'; AppId = '00000003-0000-0000-c000-000000000000'; Values = $GraphPermissions }
    @{ Name = 'WindowsDefenderATP'; AppId = 'fc780465-2017-40d4-a0c5-307022471b92'; Values = $DefenderPermissions }
)
$plan = @(foreach ($request in $requests) {
    if ($request.Values.Count -eq 0) { continue }
    $resources = @(Get-MgServicePrincipal -Filter ("appId eq '{0}'" -f $request.AppId) -All)
    if ($resources.Count -ne 1 -or !$resources[0].AccountEnabled) {
        throw "Expected one enabled $($request.Name) service principal."
    }
    $resource = $resources[0]
    foreach ($value in ($request.Values | Sort-Object -Unique)) {
        $roles = @($resource.AppRoles | Where-Object {
            $_.Value -eq $value -and $_.IsEnabled -and $_.AllowedMemberTypes -contains 'Application'
        })
        if ($roles.Count -ne 1) {
            throw "Expected one enabled Application role named '$value' on $($request.Name)."
        }
        $role = $roles[0]
        $assigned = @($assignments | Where-Object {
            $_.ResourceId -eq $resource.Id -and $_.AppRoleId -eq $role.Id
        })
        if ($assigned.Count -gt 1) {
            throw "Multiple assignments already exist for $($request.Name) role '$value'."
        }
        [pscustomobject]@{
            Resource = $request.Name
            ResourceId = $resource.Id
            Role = $role.Value
            RoleId = $role.Id
            Status = if ($assigned.Count -eq 1) { 'Already assigned' } else { 'Pending' }
        }
    }
})

foreach ($item in $plan) {
    if ($item.Status -eq 'Pending' -and
        $PSCmdlet.ShouldProcess([string]$ManagedIdentityObjectId, "Grant $($item.Resource) $($item.Role)")) {
        $null = New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $ManagedIdentityObjectId -BodyParameter @{
            principalId = $ManagedIdentityObjectId
            resourceId = $item.ResourceId
            appRoleId = $item.RoleId
        }
        $item.Status = 'Granted'
    }
}
$plan | Select-Object Resource, Role, Status
