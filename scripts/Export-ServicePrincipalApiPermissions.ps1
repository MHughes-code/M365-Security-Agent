#Requires -Version 7.0
<#
.SYNOPSIS
Exports effective Entra application role assignments for a service principal.
.DESCRIPTION
Uses Microsoft Graph PowerShell with delegated Application.Read.All. The CSV describes
effective app roles. It contains deployment-specific identifiers and belongs outside the repository.
An existing CSV at Path is replaced after all assignments and resources have been read.
.EXAMPLE
./Export-ServicePrincipalApiPermissions.ps1 -ServicePrincipalObjectId $enterpriseAppId -Path ./api-grants.csv -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateScript({ $_ -ne [guid]::Empty })][guid]$ServicePrincipalObjectId,
    [Parameter(Mandatory)][ValidateNotNullOrWhiteSpace()][string]$Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
if (!(Test-Path -LiteralPath (Split-Path -Parent $destination) -PathType Container) -or
    (Test-Path -LiteralPath $destination -PathType Container)) {
    throw 'Path must name a CSV file in an existing directory.'
}

Connect-MgGraph -Scopes Application.Read.All -ContextScope Process -NoWelcome
$null = Get-MgServicePrincipal -ServicePrincipalId $ServicePrincipalObjectId
$assignments = @(Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $ServicePrincipalObjectId -All)
$resources = @{}
$rows = @(foreach ($assignment in $assignments) {
    if (!$resources.ContainsKey($assignment.ResourceId)) {
        $resources[$assignment.ResourceId] = Get-MgServicePrincipal -ServicePrincipalId $assignment.ResourceId
    }
    $resource = $resources[$assignment.ResourceId]
    $role = $resource.AppRoles | Where-Object Id -eq $assignment.AppRoleId
    $roleValue = if ($null -eq $role) { '' } else { $role.Value }
    if ([string]::IsNullOrEmpty($roleValue)) {
        Write-Warning "Role $($assignment.AppRoleId) has no current value on $($resource.DisplayName). The IDs are retained in the export."
    }
    [pscustomobject]@{
        Resource = $resource.DisplayName
        ResourceAppId = $resource.AppId
        RoleValue = $roleValue
        RoleId = $assignment.AppRoleId
        AssignmentId = $assignment.Id
    }
})

if ($PSCmdlet.ShouldProcess($destination, 'Write effective API permissions CSV')) {
    if ($rows.Count -eq 0) {
        Set-Content -LiteralPath $destination -Value '"Resource","ResourceAppId","RoleValue","RoleId","AssignmentId"' -Encoding utf8
    } else {
        $rows | Sort-Object Resource, RoleValue, RoleId | Export-Csv -LiteralPath $destination -NoTypeInformation -Encoding utf8
    }
}
