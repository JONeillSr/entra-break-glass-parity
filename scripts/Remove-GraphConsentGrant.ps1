<#
.SYNOPSIS
    Removes the delegated consent grants that Microsoft Graph PowerShell and Graph Explorer
    collect, so a one-off admin task doesn't leave standing access behind.

.DESCRIPTION
    Every Connect-MgGraph -Scopes or Graph Explorer "Modify permissions" click consents the app
    to more delegated scopes, and those grants never expire. After a few admin tasks the Graph
    Command Line Tools app often holds Directory.ReadWrite.All, Policy.ReadWrite.*, and
    similar scopes for every admin who used it, and sometimes for the whole tenant when someone
    ticked "Consent on behalf of your organization". Run this script when the task is done.

    1. Connects to Microsoft Graph with DelegatedPermissionGrant.ReadWrite.All,
       Application.Read.All, and User.Read.All (interactive browser sign-in; no device code).
    2. For each app in -ClientAppId, lists the delegated grants it holds for the chosen users,
       flags write and send scopes, and lists any tenant-wide (AllPrincipals) admin consent
       grant.
    3. Deletes the user grants, and the admin consent grants when -IncludeAdminConsent is set.
       Each delete asks for confirmation; -WhatIf shows what would go without deleting.
    4. Disconnects from Graph so this session can't re-widen the grant it just removed.

    WHY THE SCRIPT CLEANS ITS OWN GRANT:
    The script signs in through Microsoft Graph Command Line Tools, and asking for
    DelegatedPermissionGrant.ReadWrite.All adds that scope to that app's grant for you. Keep
    GraphCommandLineTools in -ClientAppId (the default GraphAll does) so the run removes the
    access it needed, and run the script as the last step of your admin session.

    AFTERWARDS:
    The next Connect-MgGraph or Graph Explorer sign-in asks for consent again, for only the
    scopes it requests. Leave "Consent on behalf of your organization" clear on that prompt
    unless every user in the tenant really needs those scopes.

.PARAMETER ClientAppId
    The client apps whose grants are removed: application (client) IDs, or these shortcuts:
      GraphCommandLineTools  14d82eec-204b-4c2f-b7e8-296a70dab67e (Microsoft Graph PowerShell)
      GraphExplorer          de8bc8b5-d9f9-48b1-a8ad-b748da725064
      GraphAll               both of the above
    Default: GraphAll. An app that has never been used in the tenant (no service principal)
    is reported and skipped.

.PARAMETER UserPrincipalName
    The accounts whose grants are removed. Default: the account signed in to Graph. Ignored
    with -AllUsers.

.PARAMETER AllUsers
    Removes every user's own grant to the apps, not only the signed-in account's. Use it after
    several admins have used Graph PowerShell or Graph Explorer.

.PARAMETER IncludeAdminConsent
    Also removes the apps' tenant-wide (AllPrincipals) admin consent grants, created by the
    "Consent on behalf of your organization" box. Without it they are listed but kept.

.EXAMPLE
    .\Remove-GraphConsentGrant.ps1 -WhatIf

    Lists your own Graph PowerShell and Graph Explorer grants, and any tenant-wide admin
    consent, and shows what would be deleted. Nothing changes.

.EXAMPLE
    .\Remove-GraphConsentGrant.ps1

    Deletes your own Graph PowerShell and Graph Explorer grants, asking before each one. Run it
    as the last step of an admin session.

.EXAMPLE
    .\Remove-GraphConsentGrant.ps1 -IncludeAdminConsent

    Deletes your own grants and the tenant-wide admin consent grants on both apps.

.EXAMPLE
    .\Remove-GraphConsentGrant.ps1 -AllUsers -IncludeAdminConsent -WhatIf

    Shows every grant either app holds in the tenant, for every user and tenant-wide, and what
    would be deleted.

.EXAMPLE
    .\Remove-GraphConsentGrant.ps1 -ClientAppId GraphExplorer -UserPrincipalName alex@somedomainsomewhere.com

    Deletes only Alex's Graph Explorer grant. The script warns that your own Graph PowerShell
    grant still holds DelegatedPermissionGrant.ReadWrite.All after the run.

.NOTES
    Script Name  : Remove-GraphConsentGrant.ps1
    Version      : 1.0.0
    Author       : John O'Neill Sr.
    Company      : Azure Innovators
    Website      : https://www.azureinnovators.com
    Blog         : https://azureinnovators.com/blog

    Prerequisites:
    - PowerShell 7 or later and the Microsoft.Graph.Authentication module
    - Cloud Application Administrator, Application Administrator, or Privileged Role
      Administrator (DelegatedPermissionGrant.ReadWrite.All)
    - Run from a privileged access workstation; test in a nonproduction tenant first

    Change Log:
    v1.0.0 - 2026-12-04 - Initial release. Standalone version of the RemoveGrant action in
                          Invoke-InvestigationCleanup.ps1 v1.0.2 (m365-incident-response), for
                          use after any Graph PowerShell or Graph Explorer admin session. Adds
                          -AllUsers and multiple -UserPrincipalName values.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string[]]$ClientAppId = @('GraphAll'),
    [string[]]$UserPrincipalName,
    [switch]$AllUsers,
    [switch]$IncludeAdminConsent
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$GraphCliAppId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'        # Microsoft Graph Command Line Tools, same in every tenant
$GraphExplorerAppId = 'de8bc8b5-d9f9-48b1-a8ad-b748da725064'   # Graph Explorer, same in every tenant
$RiskPattern = 'ReadWrite|Write|\.Send|FullControl|AccessAsUser'

#region Resolve app IDs
$shortcuts = @{
    GraphCommandLineTools = @($GraphCliAppId)
    GraphExplorer         = @($GraphExplorerAppId)
    GraphAll              = @($GraphCliAppId, $GraphExplorerAppId)
}
$appIds = [System.Collections.Generic.List[string]]::new()
foreach ($entry in $ClientAppId) {
    $key = @($shortcuts.Keys | Where-Object { $_ -eq $entry })
    $ids = if ($key) { $shortcuts[$key[0]] } else { @($entry) }
    foreach ($id in $ids) {
        $guid = [guid]::Empty
        if (-not [guid]::TryParse($id, [ref]$guid)) {
            throw "-ClientAppId '$entry' is neither an application (client) ID nor one of: $($shortcuts.Keys -join ', ')."
        }
        if ($guid.ToString() -notin $appIds) { $appIds.Add($guid.ToString()) }
    }
}
#endregion

#region Connect
$scopes = @('DelegatedPermissionGrant.ReadWrite.All', 'Application.Read.All', 'User.Read.All')
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
$ctx = Get-MgContext
if (-not $ctx -or @($scopes | Where-Object { $_ -notin $ctx.Scopes }).Count -gt 0) {
    Write-Host "Connecting to Microsoft Graph with: $($scopes -join ', ')" -ForegroundColor Cyan
    Connect-MgGraph -Scopes $scopes -NoWelcome
    $ctx = Get-MgContext
}
if (-not $AllUsers -and -not $UserPrincipalName) { $UserPrincipalName = @($ctx.Account) }
#endregion

function Get-GraphPaged([string]$Uri) {
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
        foreach ($v in @($page.value)) { $items.Add($v) }
        $Uri = if ($page.PSObject.Properties['@odata.nextLink']) { $page.'@odata.nextLink' } else { $null }
    }
    return $items
}

$names = @{}
function Get-ObjectName([string]$Kind, [string]$Id) {
    $k = "$Kind/$Id"
    if (-not $names.ContainsKey($k)) {
        $prop = if ($Kind -eq 'users') { 'userPrincipalName' } else { 'displayName' }
        try {
            $o = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
                -Uri "https://graph.microsoft.com/v1.0/$Kind/$Id`?`$select=$prop"
            $names[$k] = $o.$prop
        } catch { $names[$k] = $Id }
    }
    $names[$k]
}

#region Gather
$userIds = @{}
if (-not $AllUsers) {
    foreach ($upn in $UserPrincipalName) {
        $u = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
            -Uri "https://graph.microsoft.com/v1.0/users/$([uri]::EscapeDataString($upn))?`$select=id,userPrincipalName"
        $userIds[$u.id] = $u.userPrincipalName
        $names["users/$($u.id)"] = $u.userPrincipalName
    }
}

$targets = [System.Collections.Generic.List[object]]::new()
foreach ($appId in $appIds) {
    $sp = @(Get-GraphPaged "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '$appId'&`$select=id,appId,displayName") |
        Select-Object -First 1
    if (-not $sp) {
        Write-Host "`n$appId`: not used in this tenant (no service principal). Nothing to remove." -ForegroundColor DarkGray
        continue
    }
    $grants = @(Get-GraphPaged "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($sp.id)'")
    $rows = foreach ($g in $grants) {
        $isAdmin = $g.consentType -eq 'AllPrincipals'
        if (-not $isAdmin -and -not $AllUsers -and -not $userIds.ContainsKey($g.principalId)) { continue }
        $list = @($g.scope -split '\s+' | Where-Object { $_ } | Sort-Object -Unique)
        [pscustomobject]@{
            Id          = $g.id
            App         = $sp.displayName
            Holder      = if ($isAdmin) { 'Tenant-wide (all users)' } else { Get-ObjectName 'users' $g.principalId }
            AdminGrant  = $isAdmin
            Resource    = Get-ObjectName 'servicePrincipals' $g.resourceId
            ScopeCount  = $list.Count
            RiskyScopes = (@($list | Where-Object { $_ -match $RiskPattern }) -join ' ')
            Scopes      = $list -join ' '
        }
    }
    $rows = @($rows)

    Write-Host "`n$($sp.displayName)" -ForegroundColor Cyan
    $userRows = @($rows | Where-Object { -not $_.AdminGrant })
    $adminRows = @($rows | Where-Object { $_.AdminGrant })
    if ($userRows.Count) {
        $userRows | Format-List Holder, Resource, ScopeCount, RiskyScopes, Scopes | Out-Host
    } else {
        $who = if ($AllUsers) { 'any user' } else { $userIds.Values -join ', ' }
        Write-Host "  No grants for $who." -ForegroundColor Green
    }
    if ($adminRows.Count) {
        $how = if ($IncludeAdminConsent) { 'It will be removed (-IncludeAdminConsent).' }
               else { 'It applies to every user and is kept. Add -IncludeAdminConsent to remove it.' }
        Write-Warning "Tenant-wide admin consent exists for $($sp.displayName). $how"
        $adminRows | Format-List Holder, Resource, ScopeCount, RiskyScopes, Scopes | Out-Host
    }
    foreach ($r in $userRows) { $targets.Add($r) }
    if ($IncludeAdminConsent) { foreach ($r in $adminRows) { $targets.Add($r) } }
}
#endregion

#region Remove
if (-not $targets.Count) { Write-Host "`nNo grants to remove." -ForegroundColor Green }
$removed = 0
foreach ($g in $targets) {
    if ($PSCmdlet.ShouldProcess("$($g.Holder) -> $($g.App) -> $($g.Resource) ($($g.ScopeCount) scopes)", "Delete $($g.App) consent grant")) {
        Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$($g.Id)"
        Write-Host "Deleted $($g.Holder) grant on $($g.App) ($($g.Resource))." -ForegroundColor Green
        $removed++
    }
}
#endregion

if ($GraphCliAppId -notin $appIds) {
    Write-Warning "This session signs in through Microsoft Graph Command Line Tools, so your grant on that app now holds DelegatedPermissionGrant.ReadWrite.All. Run the script again with -ClientAppId GraphCommandLineTools (or the default GraphAll) to remove it."
}
if (-not $WhatIfPreference) {
    Disconnect-MgGraph | Out-Null
    Write-Host "`nRemoved $removed grant(s). Disconnected from Microsoft Graph so this session can't re-widen a grant. Access tokens already issued expire within about an hour." -ForegroundColor DarkGray
}
