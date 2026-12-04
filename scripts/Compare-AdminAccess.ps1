<#
.SYNOPSIS
    Compares an original Global Administrator account with one or more break-glass accounts and
    reports every permission the break-glass accounts are missing.

.DESCRIPTION
    Compare-AdminAccess.ps1 answers one question: if the original administrator account (usually
    the account that created the tenant) is lost, can each break-glass account do everything it
    could? Global Administrator covers Entra ID and Microsoft 365, but not Azure resources,
    billing, or several workload role groups, so the script checks each of those separately.

    1. Signs in to Microsoft Graph with read-only scopes and resolves the reference account and
       each break-glass account.

    2. Collects the access each account holds in every selected area:
         - EntraRoles: directory role assignments, active and PIM-eligible, at tenant and
           administrative-unit scope, including roles held through role-assignable groups
         - AzureRbac: Azure role assignments on every management group and subscription the
           signed-in account can see, including inherited and group-based assignments
         - Billing: billing account and billing profile role assignments
         - Exchange: Exchange Online role group membership (opt-in, needs a second sign-in)
         - Ownership: app registrations, enterprise apps and groups the account owns

    3. Compares each break-glass account with the reference account and marks every item:
         - Missing: the reference account has it and the break-glass account does not
         - Weaker: both have it, but the reference holds it permanently and the break-glass
           account holds it time-bound
         - Match: both have it
         - Covered: the break-glass account holds it through a parent scope, such as Owner at
           the Tenant Root Group covering a subscription, or Billing account owner covering a
           billing profile
         - Extra: only the break-glass account has it (fine, listed for completeness)
         - Info: ownership the break-glass account lacks (Global Administrator can manage the
           object anyway), or an Azure role it can grant itself because it holds Owner or
           User Access Administrator at or above that scope

    4. Checks that each break-glass account can actually sign in during an emergency
       (Readiness area): account enabled, cloud-only, .onmicrosoft.com domain, Global
       Administrator active and permanent, FIDO2 security keys registered, password reset
       (self-service password reset for administrators, and whether the account is in scope of
       the user password reset policy), password expiry, and which enabled Conditional Access
       policies apply to it.

    5. Prints a summary per break-glass account with the fix for each gap, writes the full
       comparison to a CSV file, and creates a color-coded PDF summary beside it:
         - Green: matches the reference account, covered through a parent scope, or ready
         - Yellow: does not match, or needs attention
         - Red: not checked (areas left out or that failed, scopes the signed-in account could
           not read, and items this script never compares)
         - Grey: for information only, no action needed

    WHAT IT CANNOT SEE:
    Azure and billing results only cover scopes the signed-in account can read. Sign in as the
    reference account, or as an account with Reader at the Tenant Root Group and billing reader
    access, or the comparison is incomplete. The run notes list how many subscriptions and
    management groups were checked. Azure PIM-eligible assignments, pay-as-you-go Account
    administrator, Power Platform environment roles, Purview role groups, and services outside
    the tenant (Azure DevOps, Partner Center, domain registrar) are not compared.

    SIGN-INS:
    A full run asks you to sign in up to three times, in this order. Sign in as the reference
    account each time, or as an account that can read everything the reference account holds.
      1. Exchange Online (Exchange area only): a browser tab opened by a separate PowerShell
         process. The Exchange module ships a different version of the MSAL sign-in library
         than Microsoft Graph and Az, and only one version can load in a process, so Exchange
         runs on its own and hands back its role group membership as a temporary JSON file.
         When it finishes, the script prints how many memberships it read. If this sign-in
         fails, Exchange is skipped with a warning and the run continues.
      2. Microsoft Graph: read-only scopes for roles, users, ownership, authentication methods
         and Conditional Access. Skipped when the current Graph session already has the
         scopes and tenant.
      3. Azure (AzureRbac and Billing areas only): skipped when you are already signed in to
         the same tenant. The subscription picker is turned off for this run because every
         visible subscription is checked anyway.
    Each sign-in this script opens is closed when it finishes. A warning about clearing the
    persisted MSAL token cache during Disconnect-MgGraph is harmless.

    SAFETY:
    Read-only. The script never creates, changes, or removes an assignment. The Fix column
    gives the command or portal path; you run it yourself after review.

.PARAMETER ReferenceUpn
    User principal name of the account to match, normally the original Global Administrator
    that created the tenant.

.PARAMETER BreakGlassUpn
    One or more break-glass account UPNs to check against the reference account.

.PARAMETER TenantId
    Tenant ID or primary domain to sign in to. Default: the tenant of the current Microsoft
    Graph context, or the home tenant of the account you sign in with.

.PARAMETER Area
    Which areas to compare: EntraRoles, AzureRbac, Billing, Exchange, Ownership, Readiness.
    Default: every area except Exchange, which needs the ExchangeOnlineManagement module and a
    separate sign-in.

.PARAMETER OutputPath
    Path of the CSV report. Default: AdminAccess-Compare-<timestamp>.csv beside this script.
    The report contains account names and object IDs; keep it with your private records.
    The PDF summary is written beside it with the same name and a .pdf extension.

.PARAMETER NoPdf
    Skips the PDF summary and writes only the CSV report.

.PARAMETER PassThru
    Also returns the comparison rows as objects, for filtering in the pipeline.

.EXAMPLE
    .\Compare-AdminAccess.ps1 -ReferenceUpn admin@somedomainsomewhere.com -BreakGlassUpn bg01@somedomainsomewhere.onmicrosoft.com,bg02@somedomainsomewhere.onmicrosoft.com

    Compares both break-glass accounts with the original administrator in every default area and
    writes the CSV report beside the script.

.EXAMPLE
    .\Compare-AdminAccess.ps1 -ReferenceUpn admin@somedomainsomewhere.com -BreakGlassUpn bg01@somedomainsomewhere.onmicrosoft.com -Area EntraRoles,AzureRbac,Readiness

    Checks only directory roles, Azure role assignments, and sign-in readiness.

.EXAMPLE
    $r = .\Compare-AdminAccess.ps1 -ReferenceUpn admin@somedomainsomewhere.com -BreakGlassUpn bg01@somedomainsomewhere.onmicrosoft.com -Area EntraRoles,Exchange -PassThru
    $r | Where-Object Status -in 'Missing','Weaker','Gap' | Format-Table Account, Area, Item, Scope, Fix -Wrap

    Includes Exchange Online role groups and lists only the items that need action.

.NOTES
    Script Name  : Compare-AdminAccess.ps1
    Version      : 1.0.7
    Author       : John O'Neill Sr.
    Company      : Azure Innovators
    Website      : https://www.azureinnovators.com
    Blog         : https://azureinnovators.com/blog

    Prerequisites:
    - PowerShell 7.0 or later
    - Microsoft.Graph.Authentication module: Install-Module Microsoft.Graph.Authentication
    - Graph delegated scopes (read-only, requested at sign-in): User.Read.All,
      Directory.Read.All, RoleManagement.Read.Directory, Application.Read.All, Policy.Read.All,
      UserAuthenticationMethod.Read.All, AuditLog.Read.All (password reset registration report)
    - AzureRbac and Billing areas: Az.Accounts and Az.Resources modules
    - Exchange area: ExchangeOnlineManagement module
    - PDF summary: Microsoft Edge (prints the report in headless mode). Without Edge the
      script keeps an HTML summary you can print to PDF yourself
    - PIM-eligible roles and permanent versus time-bound detail need Microsoft Entra ID P2;
      without it every active assignment is treated as permanent
    - Signing in adds the read-only scopes above to your Microsoft Graph Command Line Tools
      consent. Review that grant afterwards if you keep it minimal.

    Change Log:
    v1.0.7 - 2026-12-04 - Readiness checks password reset and password expiry. Admin password
                          reset that is still on is a Warning. An account in scope of the user
                          password reset policy is a Gap when it isn't registered for it:
                          turning off admin password reset doesn't take administrators out of
                          that policy, and its sign-ins stop at a registration prompt it can't
                          complete (error 50125). A password that can expire is a Gap when the
                          domain sets an expiry and a Warning when the tenant never expires
                          passwords today. Adds the AuditLog.Read.All scope for the password
                          reset registration report.
    v1.0.6 - 2026-12-03 - An Azure role the break-glass account can grant itself (it holds
                          Owner, User Access Administrator or Role Based Access Control
                          Administrator at or above the scope) is now Info, with the command
                          to run if it is ever needed, instead of Missing. This covers Key
                          Vault and storage data roles deliberately not copied.
                          Conditional Access: a block limited to device code flow or
                          authentication transfer is Ready. Report-only policies are now
                          judged as if turned on, so a break-glass policy requiring
                          phishing-resistant MFA says it is safe to turn on instead of
                          suggesting an exclusion. The built-in phishing-resistant strength
                          is recognized by ID when its name is not returned.
                          Headless Edge no longer prints "bytes written to file".
    v1.0.5 - 2026-12-03 - Adds a color-coded PDF summary beside the CSV (green matches,
                          yellow does not match, red not checked, grey information), printed
                          with headless Microsoft Edge. New -NoPdf switch skips it.
                          Fixes the Conditional Access check for an account in no groups:
                          an empty exclude list matched it, so every policy looked
                          excluded.
    v1.0.4 - 2026-12-03 - Inherited access now counts. A new Covered status marks an Azure
                          role the break-glass account holds at a parent scope (Tenant Root
                          Group, management group, subscription) and a billing profile role
                          covered by Billing account owner. v1.0.3 listed each of those as
                          Missing even after the parent assignment was made.
                          Root-scope User Access Administrator on the reference account is
                          reported as Info (elevated access) instead of a role to copy.
                          Conditional Access: a block policy limited to legacy
                          authentication is Ready, a block narrowed by apps, locations,
                          platforms or risk is Review, and an MFA-only policy is Ready when
                          a FIDO2 key is registered. v1.0.3 flagged the legacy block as a
                          Gap.
                          Console lists each action item with its Fix on its own line
                          (the v1.0.3 table cut the Fix column off), shortens Azure resource
                          scopes, uses the UPN as typed in every row, and no longer passes
                          the obsolete -NoTypeInformation to Export-Csv.
    v1.0.3 - 2026-12-03 - Help: added a SIGN-INS section explaining the three sign-ins
                          (Exchange Online, Microsoft Graph, Azure), their order, when each
                          is skipped, and why Exchange runs in a separate process.
    v1.0.2 - 2026-12-03 - Exchange Online now runs in a separate PowerShell process and hands
                          back its role group membership as JSON. In v1.0.1, loading the
                          Exchange module first broke the Microsoft Graph sign-in ("Method
                          not found ... WithLogging"), because the two modules ship
                          different versions of the MSAL library and only one can load in a
                          process.
    v1.0.1 - 2026-12-03 - Exchange Online now signs in first, before Microsoft Graph and Az
                          load their own sign-in libraries, and with -DisableWAM. In v1.0.0
                          the Exchange sign-in failed with a NullReferenceException in the
                          Windows broker and stopped the whole run. A failed Exchange
                          sign-in now skips that area with a warning instead.
                          Azure sign-in no longer shows the subscription picker.
    v1.0.0 - 2026-12-03 - Initial release. Compares Entra roles (active, eligible, group-based,
                          administrative-unit scoped), Azure RBAC, billing roles, Exchange
                          role groups and object ownership, and checks break-glass sign-in
                          readiness, including Conditional Access coverage and FIDO2 keys.
#>

#Requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ReferenceUpn,

    [Parameter(Mandatory)]
    [string[]]$BreakGlassUpn,

    [string]$TenantId,

    [ValidateSet('EntraRoles', 'AzureRbac', 'Billing', 'Exchange', 'Ownership', 'Readiness')]
    [string[]]$Area = @('EntraRoles', 'AzureRbac', 'Billing', 'Ownership', 'Readiness'),

    [string]$OutputPath = (Join-Path $PSScriptRoot ("AdminAccess-Compare-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))),

    [switch]$NoPdf,

    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '1.0.7'
$RequestedArea = $Area
$G = 'https://graph.microsoft.com/v1.0'
$GlobalAdminTemplateId = '62e90394-69f5-4237-9190-012177145e10'
$PhishingResistantStrengthId = '00000000-0000-0000-0000-000000000004'   # built-in "Phishing-resistant MFA" strength
$GraphScopes = @('User.Read.All', 'Directory.Read.All', 'RoleManagement.Read.Directory', 'Application.Read.All',
    'Policy.Read.All', 'UserAuthenticationMethod.Read.All', 'AuditLog.Read.All')

$script:Notes = [System.Collections.Generic.List[string]]::new()
$script:NameCache = @{}
$script:ArmRoleNames = @{}
$script:AdminSspr = $null
$script:DomainExpiry = @{}

#region Helpers

function Add-Note([string]$Text) {
    if (-not $script:Notes.Contains($Text)) { $script:Notes.Add($Text) }
}

function Invoke-GraphGet([string]$Uri) {
    $next = $Uri
    while ($next) {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject -ErrorAction Stop
        if ($resp.PSObject.Properties.Name -contains 'value') { $resp.value } else { $resp }
        $next = $resp.'@odata.nextLink'
    }
}

function Invoke-ArmGet([string]$Path) {
    $next = $null
    do {
        $resp = if ($next) { Invoke-AzRestMethod -Method GET -Uri $next } else { Invoke-AzRestMethod -Method GET -Path $Path }
        if ($resp.StatusCode -ge 400) { throw "ARM $($resp.StatusCode) on ${Path}: $($resp.Content)" }
        $json = $resp.Content | ConvertFrom-Json
        if ($json.PSObject.Properties.Name -contains 'value') { $json.value } else { $json }
        $next = $json.nextLink
    } while ($next)
}

function Get-DirectoryObjectName([string]$Id) {
    if (-not $Id) { return '' }
    if ($script:NameCache.ContainsKey($Id)) { return $script:NameCache[$Id] }
    $name = $Id
    try { $name = (Invoke-MgGraphRequest -Method GET -Uri "$G/directoryObjects/${Id}?`$select=displayName" -OutputType PSObject).displayName } catch { }
    $script:NameCache[$Id] = $name
    $name
}

function Resolve-DirectoryScope([string]$ScopeId) {
    if (-not $ScopeId -or $ScopeId -eq '/') { return 'Tenant (/)' }
    if ($ScopeId -match '^/administrativeUnits/(.+)$') {
        $key = "au:$($Matches[1])"
        if (-not $script:NameCache.ContainsKey($key)) {
            $n = $Matches[1]
            try { $n = (Invoke-MgGraphRequest -Method GET -Uri "$G/directory/administrativeUnits/$($Matches[1])?`$select=displayName" -OutputType PSObject).displayName } catch { }
            $script:NameCache[$key] = "AU: $n"
        }
        return $script:NameCache[$key]
    }
    if ($ScopeId -match '^/([0-9a-fA-F-]{36})$') { return "Object: $(Get-DirectoryObjectName $Matches[1])" }
    $ScopeId
}

function New-AccessItem {
    param([string]$Area, [string]$Item, [string]$Scope, [string]$ScopeId, [string]$Type, [string]$Detail, [string]$TemplateId)
    [pscustomobject]@{
        Key        = "$Area|$Item|$ScopeId|$Type"
        Area       = $Area
        Item       = $Item
        Scope      = $Scope
        ScopeId    = $ScopeId
        Type       = $Type
        Detail     = $Detail
        TemplateId = $TemplateId
    }
}

function New-ResultRow {
    param([string]$Account, [string]$Status, [string]$Area, [string]$Item, [string]$Scope, [string]$Type,
        [string]$ReferenceDetail, [string]$AccountDetail, [string]$Fix)
    [pscustomobject][ordered]@{
        Account         = $Account
        Status          = $Status
        Area            = $Area
        Item            = $Item
        Scope           = $Scope
        Type            = $Type
        ReferenceDetail = $ReferenceDetail
        AccountDetail   = $AccountDetail
        Fix             = $Fix
    }
}

function Get-ExpirationText($Schedule) {
    if (-not $Schedule) { return 'Permanent' }
    if ($Schedule.scheduleInfo.expiration.type -eq 'noExpiration') { return 'Permanent' }
    "Expires $($Schedule.scheduleInfo.expiration.endDateTime)"
}

#endregion

#region Collectors

function Get-EntraRoleItem($User) {
    $principals = @([pscustomobject]@{ Id = $User.id; Via = '' })
    foreach ($grp in @(Invoke-GraphGet "$G/users/$($User.id)/transitiveMemberOf/microsoft.graph.group?`$select=id,displayName,isAssignableToRole")) {
        if ($grp.isAssignableToRole) { $principals += [pscustomobject]@{ Id = $grp.id; Via = " via group $($grp.displayName)" } }
    }

    foreach ($p in $principals) {
        $schedules = @{}
        try {
            foreach ($s in @(Invoke-GraphGet "$G/roleManagement/directory/roleAssignmentSchedules?`$filter=principalId eq '$($p.Id)'")) {
                $schedules["$($s.roleDefinitionId)|$($s.directoryScopeId)"] = $s
            }
        }
        catch { Add-Note 'PIM schedules could not be read (Entra ID P2 needed): active roles are shown as Permanent.' }

        foreach ($a in @(Invoke-GraphGet "$G/roleManagement/directory/roleAssignments?`$filter=principalId eq '$($p.Id)'")) {
            $s = $schedules["$($a.roleDefinitionId)|$($a.directoryScopeId)"]
            if ($s -and $s.assignmentType -eq 'Activated') { continue }   # an activated eligible role; the eligibility row covers it
            $role = $script:RoleDefs[$a.roleDefinitionId]
            $name = if ($role) { $role.displayName } else { $a.roleDefinitionId }
            New-AccessItem -Area 'EntraRoles' -Item $name -Scope (Resolve-DirectoryScope $a.directoryScopeId) -ScopeId $a.directoryScopeId `
                -Type 'Active' -Detail ((Get-ExpirationText $s) + $p.Via) -TemplateId $role.templateId
        }

        try {
            foreach ($e in @(Invoke-GraphGet "$G/roleManagement/directory/roleEligibilitySchedules?`$filter=principalId eq '$($p.Id)'")) {
                $role = $script:RoleDefs[$e.roleDefinitionId]
                $name = if ($role) { $role.displayName } else { $e.roleDefinitionId }
                New-AccessItem -Area 'EntraRoles' -Item $name -Scope (Resolve-DirectoryScope $e.directoryScopeId) -ScopeId $e.directoryScopeId `
                    -Type 'Eligible' -Detail ((Get-ExpirationText $e) + $p.Via) -TemplateId $role.templateId
            }
        }
        catch { Add-Note 'PIM eligible assignments could not be read (Entra ID P2 needed): eligible roles are not compared.' }
    }
}

function Get-AzureScopeName([string]$ScopeId) {
    if ($ScopeId -eq '/') { return 'Root (/)' }
    if ($ScopeId -match '^/providers/Microsoft\.Management/managementGroups/([^/]+)$') {
        $n = $script:MgNames[$Matches[1]]
        return "MG: $(if ($n) { $n } else { $Matches[1] })"
    }
    if ($ScopeId -match '^/subscriptions/([^/]+)(.*)$') {
        $n = $script:SubNames[$Matches[1]]
        $name = "Sub: $(if ($n) { $n } else { $Matches[1] })"
        $rest = $Matches[2]
        if ($rest -match '^/resourceGroups/([^/]+)(?:/providers/.+/([^/]+))?$') {
            $name += " > $($Matches[1])"
            if ($Matches[2]) { $name += " > $($Matches[2])" }
        }
        elseif ($rest) { $name += $rest }
        return $name
    }
    $ScopeId
}

function Get-SubscriptionScope([string]$ScopeId) {
    if ($ScopeId -match '^(/subscriptions/[^/]+)') { return $Matches[1] }
    ''
}

function Get-ArmRoleName([string]$RoleDefinitionId, [string]$ApiVersion) {
    $guid = ($RoleDefinitionId -split '/')[-1]
    if (-not $script:ArmRoleNames.ContainsKey($guid)) {
        $n = $guid
        try { $n = (Invoke-ArmGet "${RoleDefinitionId}?api-version=$ApiVersion").properties.roleName } catch { }
        $script:ArmRoleNames[$guid] = $n
    }
    $script:ArmRoleNames[$guid]
}

function Get-AzureRbacItem($User) {
    $seen = @{}
    foreach ($scope in $script:AzureScopes) {
        $list = $null
        try { $list = @(Invoke-ArmGet "$scope/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=assignedTo('$($User.id)')") }
        catch {
            try { $list = @(Invoke-ArmGet "$scope/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=principalId eq '$($User.id)'") }
            catch { Add-Note "Azure scope not readable, skipped: $(Get-AzureScopeName $scope)"; continue }
        }
        foreach ($ra in $list) {
            # AppliesTo records every queried scope the assignment showed up on (inherited ones included),
            # so the comparison can tell when a management-group assignment covers a subscription
            if (-not $seen.ContainsKey($ra.id)) {
                $via = if ($ra.properties.principalId -eq $User.id) { 'Direct' } else { "Group: $(Get-DirectoryObjectName $ra.properties.principalId)" }
                $item = New-AccessItem -Area 'AzureRbac' -Item (Get-ArmRoleName $ra.properties.roleDefinitionId '2022-04-01') `
                    -Scope (Get-AzureScopeName $ra.properties.scope) -ScopeId $ra.properties.scope -Type 'Active' -Detail $via
                $item | Add-Member -NotePropertyName AppliesTo -NotePropertyValue ([System.Collections.Generic.List[string]]::new())
                $seen[$ra.id] = $item
            }
            $seen[$ra.id].AppliesTo.Add($scope)
        }
    }
    $seen.Values
}

function Test-AzureScopeCover($Cand, [string]$RefScopeId) {
    # true when the candidate assignment sits at or above the reference scope
    $sub = Get-SubscriptionScope $RefScopeId
    $Cand.ScopeId -eq '/' -or $Cand.ScopeId -eq $RefScopeId -or $RefScopeId -like "$($Cand.ScopeId)/*" -or
    ($sub -and $Cand.ScopeId -like '/providers/Microsoft.Management/*' -and $Cand.AppliesTo -contains $sub)
}

function Find-GrantingItem($RefItem, $Candidate) {
    # an Azure role the break-glass account can grant itself: it holds a role-assignment role at or above the scope
    if ($RefItem.Area -ne 'AzureRbac') { return }
    $Candidate | Where-Object {
        $_.Area -eq 'AzureRbac' -and $_.Item -in 'Owner', 'User Access Administrator', 'Role Based Access Control Administrator' -and
        (Test-AzureScopeCover $_ $RefItem.ScopeId)
    } | Select-Object -First 1
}

function Find-CoveringItem($RefItem, $Candidate) {
    switch ($RefItem.Area) {
        'AzureRbac' {
            $Candidate | Where-Object {
                $_.Area -eq 'AzureRbac' -and $_.Item -eq $RefItem.Item -and $_.Key -ne $RefItem.Key -and
                (Test-AzureScopeCover $_ $RefItem.ScopeId)
            } | Select-Object -First 1
        }
        'Billing' {
            $Candidate | Where-Object {
                $_.Area -eq 'Billing' -and $RefItem.ScopeId -like "$($_.ScopeId)/*" -and
                ($_.Item -eq $RefItem.Item -or $_.Item -eq 'Billing account owner')
            } | Select-Object -First 1
        }
    }
}

function Get-BillingItem($User) {
    foreach ($b in $script:BillingAssignments) {
        if ($b.Assignment.properties.principalId -ne $User.id) { continue }
        New-AccessItem -Area 'Billing' -Item (Get-ArmRoleName $b.Assignment.properties.roleDefinitionId $b.ApiVersion) `
            -Scope $b.ScopeName -ScopeId $b.ScopeId -Type 'Active' -Detail 'Direct'
    }
}

function Get-ExchangeItem($User) {
    foreach ($m in $script:ExoMembership) {
        if ($m.ObjectId -eq $User.id) {
            New-AccessItem -Area 'Exchange' -Item $m.RoleGroup -Scope 'Organization' -ScopeId 'exo' -Type 'Member' -Detail 'Direct'
        }
    }
}

function Get-OwnershipItem($User) {
    foreach ($o in @(Invoke-GraphGet "$G/users/$($User.id)/ownedObjects?`$select=id,displayName")) {
        $kind = switch ($o.'@odata.type') {
            '#microsoft.graph.application' { 'App registration' }
            '#microsoft.graph.servicePrincipal' { 'Enterprise app' }
            '#microsoft.graph.group' { 'Group' }
            default { ($o.'@odata.type' -replace '^#microsoft\.graph\.', '') }
        }
        New-AccessItem -Area 'Ownership' -Item $o.displayName -Scope $kind -ScopeId $o.id -Type $kind -Detail 'Owner'
    }
}

#endregion

#region Compare and readiness

function Get-FixText($Item, [string]$Upn, [string]$ObjectId) {
    switch ($Item.Area) {
        'EntraRoles' {
            if ($Item.Type -eq 'Eligible') { "Make $Upn eligible for $($Item.Item) at $($Item.Scope), or better, assign it Active and Permanent." }
            else { "Assign $($Item.Item) to $Upn at $($Item.Scope) as Active, Permanent (Entra admin center > Roles and administrators)." }
        }
        'AzureRbac' { "New-AzRoleAssignment -ObjectId $ObjectId -RoleDefinitionName '$($Item.Item)' -Scope '$($Item.ScopeId)'" }
        'Billing' { "Cost Management + Billing > $($Item.Scope) > Access control (IAM): add $Upn as $($Item.Item)." }
        'Exchange' { "Add-RoleGroupMember -Identity '$($Item.Item)' -Member $Upn" }
        'Ownership' { "No action needed for access: Global Administrator can manage this $($Item.Type.ToLower()) without owning it. Add $Upn as an owner only if a process depends on owners." }
    }
}

function Compare-AccessItem($Reference, $Candidate, [string]$Upn, [string]$ObjectId) {
    $refMap = [ordered]@{}
    foreach ($i in $Reference) { if (-not $refMap.Contains($i.Key)) { $refMap[$i.Key] = $i } }
    $candMap = @{}
    foreach ($i in $Candidate) { if (-not $candMap.ContainsKey($i.Key)) { $candMap[$i.Key] = $i } }

    foreach ($k in $refMap.Keys) {
        $r = $refMap[$k]
        if ($candMap.ContainsKey($k)) {
            $c = $candMap[$k]
            $weaker = $r.Detail -like 'Permanent*' -and $c.Detail -notlike 'Permanent*'
            $status = if ($weaker) { 'Weaker' } else { 'Match' }
            $fix = if ($weaker) { "Make the $($r.Item) assignment for $Upn permanent." } else { '' }
            New-ResultRow $Upn $status $r.Area $r.Item $r.Scope $r.Type $r.Detail $c.Detail $fix
        }
        elseif ($r.Area -eq 'AzureRbac' -and $r.Item -eq 'User Access Administrator' -and $r.ScopeId -eq '/') {
            New-ResultRow $Upn 'Info' $r.Area $r.Item $r.Scope $r.Type $r.Detail '' ("This is elevated access ('Access management for Azure resources') " +
                "on the reference account. Don't copy it: $Upn can elevate itself as Global Administrator when needed. " +
                'Turn it off on the reference account when you are not using it.')
        }
        elseif ($cover = Find-CoveringItem $r $Candidate) {
            New-ResultRow $Upn 'Covered' $r.Area $r.Item $r.Scope $r.Type $r.Detail "Inherited: $($cover.Item) at $($cover.Scope)" ''
        }
        elseif ($grant = Find-GrantingItem $r $Candidate) {
            New-ResultRow $Upn 'Info' $r.Area $r.Item $r.Scope $r.Type $r.Detail "Can grant itself: $($grant.Item) at $($grant.Scope)" `
                ("Not copied on purpose; standing data access isn't needed on a break-glass account. If it is ever needed, sign in as $Upn and run: " +
                (Get-FixText $r $Upn $ObjectId))
        }
        else {
            $status = if ($r.Area -eq 'Ownership') { 'Info' } else { 'Missing' }
            New-ResultRow $Upn $status $r.Area $r.Item $r.Scope $r.Type $r.Detail '' (Get-FixText $r $Upn $ObjectId)
        }
    }
    foreach ($k in $candMap.Keys) {
        if (-not $refMap.Contains($k)) {
            $c = $candMap[$k]
            New-ResultRow $Upn 'Extra' $c.Area $c.Item $c.Scope $c.Type '' $c.Detail ''
        }
    }
}

function Get-StrengthName($Strength) {
    # list responses may carry only the strength's id; look the name up once and cache it
    if (-not $Strength) { return '' }
    if ($Strength.displayName) { return $Strength.displayName }
    $key = "strength:$($Strength.id)"
    if (-not $script:NameCache.ContainsKey($key)) {
        $n = $Strength.id
        try { $n = (Invoke-MgGraphRequest -Method GET -Uri "$G/policies/authenticationStrengthPolicies/$($Strength.id)?`$select=displayName" -OutputType PSObject).displayName } catch { }
        $script:NameCache[$key] = $n
    }
    $script:NameCache[$key]
}

function Test-CaUserCondition($Users, [string]$Prefix, [string]$UserId, $GroupIds, $RoleIds) {
    # drop nulls: an empty condition must never match an account with no groups or roles
    $u = @($Users."${Prefix}Users" | Where-Object { $_ })
    $g = @($Users."${Prefix}Groups" | Where-Object { $_ })
    $r = @($Users."${Prefix}Roles" | Where-Object { $_ })
    ($u -contains 'All') -or ($u -contains $UserId) -or
    (@($g | Where-Object { $GroupIds -contains $_ }).Count -gt 0) -or
    (@($r | Where-Object { $RoleIds -contains $_ }).Count -gt 0)
}

function Get-ReadinessRow($User, $EntraItems, [string]$Upn) {
    $upn = $Upn
    $row = { param($Status, $Check, $Detail, $Fix) New-ResultRow $upn $Status 'Readiness' $Check '' '' '' $Detail $Fix }

    if ($User.accountEnabled) { & $row 'Ready' 'Account enabled' 'Enabled' '' }
    else { & $row 'Gap' 'Account enabled' 'Disabled' "Enable $upn; a disabled break-glass account can't sign in." }

    if ($User.onPremisesSyncEnabled -eq $true) { & $row 'Gap' 'Cloud-only account' 'Synced from on-premises AD' 'Use a cloud-only account; a synced account fails when sync or on-premises AD fails.' }
    else { & $row 'Ready' 'Cloud-only account' 'Cloud-only' '' }

    if ($upn -like '*.onmicrosoft.com') { & $row 'Ready' 'onmicrosoft.com domain' $upn '' }
    else { & $row 'Warning' 'onmicrosoft.com domain' $upn "Use the tenant's .onmicrosoft.com domain so a federation or custom-domain problem can't lock the account out." }

    $ga = @($EntraItems | Where-Object { $_.TemplateId -eq $GlobalAdminTemplateId -and $_.ScopeId -eq '/' })
    $gaActive = $ga | Where-Object Type -eq 'Active' | Select-Object -First 1
    if ($gaActive -and $gaActive.Detail -like 'Permanent*') { & $row 'Ready' 'Global Administrator' "Active, $($gaActive.Detail)" '' }
    elseif ($gaActive) { & $row 'Warning' 'Global Administrator' "Active, $($gaActive.Detail)" 'Make the Global Administrator assignment permanent.' }
    elseif ($ga) { & $row 'Gap' 'Global Administrator' 'Eligible only' 'Assign Global Administrator as Active and Permanent; PIM activation may be unavailable in an emergency.' }
    elseif ($script:Area -contains 'EntraRoles') { & $row 'Gap' 'Global Administrator' 'Not assigned' 'Assign Global Administrator as Active and Permanent.' }

    $keyCount = 0
    try {
        $keys = @(Invoke-GraphGet "$G/users/$($User.id)/authentication/fido2Methods")
        $keyCount = $keys.Count
        switch ($keys.Count) {
            0 { & $row 'Gap' 'FIDO2 security keys' 'None registered' "Register two FIDO2 keys (stored separately) for $upn, unless it uses certificate-based authentication. Microsoft's mandatory MFA blocks password-only sign-in to the admin portals." }
            1 { & $row 'Warning' 'FIDO2 security keys' '1 registered' 'Register a second key and store it separately.' }
            default { & $row 'Ready' 'FIDO2 security keys' "$($keys.Count) registered" '' }
        }
    }
    catch { & $row 'Review' 'FIDO2 security keys' "Could not read: $($_.Exception.Message)" 'Check Authentication methods for the account in the Entra admin center.' }

    # Password reset: turning off admin password reset doesn't take administrators out of the
    # user policy; in its scope they're sent to a registration prompt they can't complete
    if ($null -ne $script:AdminSspr) {
        if ($script:AdminSspr) { & $row 'Warning' 'Admin password reset' 'On for administrators (AllowedToUseSSPR is True)' 'Update-MgPolicyAuthorizationPolicy -AllowedToUseSSPR:$false (scope Policy.ReadWrite.Authorization)' }
        else { & $row 'Ready' 'Admin password reset' 'Off for administrators' '' }
    }
    $ssprFix = "Take $upn out of the user password reset policy: set it to None, or to Selected with one group that leaves administrators out (the policy takes one group and no exclusions). Changes can take up to an hour."
    try {
        $reg = Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri "$G/reports/authenticationMethods/userRegistrationDetails/$($User.id)"
        $asOf = if ($reg.lastUpdatedDateTime) { " (report as of $($reg.lastUpdatedDateTime))" } else { '' }
        if ($reg.isSsprEnabled -and -not $reg.isSsprRegistered) { & $row 'Gap' 'Password reset scope' "In scope of password reset but can't register for it; sign-ins stop at a registration prompt (error 50125)$asOf" $ssprFix }
        elseif ($reg.isSsprEnabled) { & $row 'Warning' 'Password reset scope' "In scope of password reset and registered for it$asOf" $ssprFix }
        else { & $row 'Ready' 'Password reset scope' "Not in scope of password reset$asOf" '' }
    }
    catch { & $row 'Review' 'Password reset scope' "Could not read the registration report: $($_.Exception.Message)" "Check the Password reset Properties page. $ssprFix" }

    # Password expiry
    $expiryFix = "Update-MgUser -UserId $upn -PasswordPolicies DisablePasswordExpiration"
    if ("$($User.passwordPolicies)" -match 'DisablePasswordExpiration') { & $row 'Ready' 'Password expiry' 'Never expires (account setting)' '' }
    else {
        $domain = $upn.Split('@')[-1]
        if (-not $script:DomainExpiry.ContainsKey($domain)) {
            $script:DomainExpiry[$domain] = try { [long](Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri "$G/domains/$domain").passwordValidityPeriodInDays } catch { $null }
        }
        $days = $script:DomainExpiry[$domain]
        if ($null -eq $days) { & $row 'Warning' 'Password expiry' "Can expire; the domain's expiry policy could not be read" $expiryFix }
        elseif ($days -lt 2147483647) { & $row 'Gap' 'Password expiry' "Expires after $days days; a password nobody uses won't get changed" $expiryFix }
        else { & $row 'Warning' 'Password expiry' 'Follows the tenant policy (never expires today)' $expiryFix }
    }

    $groupIds = @(Invoke-GraphGet "$G/users/$($User.id)/transitiveMemberOf?`$select=id" | ForEach-Object { $_.id } | Where-Object { $_ })
    $roleIds = @($EntraItems | Where-Object Type -eq 'Active' | ForEach-Object TemplateId | Where-Object { $_ })
    $applied = 0
    foreach ($p in $script:CaPolicies) {
        if ($p.state -eq 'disabled' -or -not $p.conditions.users) { continue }
        $users = $p.conditions.users
        $included = Test-CaUserCondition $users 'include' $User.id $groupIds $roleIds
        $excluded = Test-CaUserCondition $users 'exclude' $User.id $groupIds $roleIds
        if (-not $included -or $excluded) { continue }

        $controls = @($p.grantControls.builtInControls | Where-Object { $_ })
        $strength = $p.grantControls.authenticationStrength
        $strengthName = Get-StrengthName $strength
        $c = $p.conditions
        $clientApps = @($c.clientAppTypes | Where-Object { $_ -and $_ -ne 'all' })
        $legacyOnly = $clientApps.Count -gt 0 -and -not @($clientApps | Where-Object { $_ -notin 'exchangeActiveSync', 'other' })
        $flows = @(([string]$c.authenticationFlows.transferMethods) -split ',' | Where-Object { $_ -and $_ -ne 'unknownFutureValue' })
        $narrowed = @($c.applications.includeApplications) -notcontains 'All' -or $c.locations -or $c.platforms -or
            @($c.signInRiskLevels | Where-Object { $_ }).Count -or @($c.userRiskLevels | Where-Object { $_ }).Count -or $clientApps.Count

        # classify as if enforced; report-only policies are reported as Info below
        if ($controls -contains 'block' -and $legacyOnly) {
            $status, $detail, $fix = 'Ready', 'Blocks legacy authentication only, which a break-glass account never uses', ''
        }
        elseif ($controls -contains 'block' -and $flows.Count) {
            $status, $detail, $fix = 'Ready', "Blocks $(($flows -replace 'deviceCodeFlow', 'device code flow' -replace 'authenticationTransfer', 'authentication transfer') -join ' and ') only; browser sign-in with a FIDO2 key is unaffected", ''
        }
        elseif ($controls -contains 'block' -and $narrowed) {
            $status, $detail, $fix = 'Review', 'Blocks under some conditions (apps, locations, platforms or risk)', "Confirm none of those conditions can match an emergency sign-in by $upn, or exclude it."
        }
        elseif ($controls -contains 'block') {
            $status, $detail, $fix = 'Gap', 'Can block this account', "Exclude $upn (or its break-glass group) from this policy."
        }
        elseif ($strength -and ($strength.id -eq $PhishingResistantStrengthId -or $strengthName -match 'phishing')) {
            if ($keyCount -gt 0) { $status, $detail, $fix = 'Ready', "Requires $strengthName, which the registered FIDO2 key meets", '' }
            else { $status, $detail, $fix = 'Gap', "Requires $strengthName, but no FIDO2 key is registered", "Register two FIDO2 keys for $upn before this policy is enforced." }
        }
        elseif (-not $strength -and $controls.Count -and -not @($controls | Where-Object { $_ -ne 'mfa' }) -and $keyCount -gt 0) {
            $status, $detail, $fix = 'Ready', 'Requires MFA, which the registered FIDO2 key meets', ''
        }
        else {
            $what = @($controls) + @($(if ($strength) { "strength: $strengthName" })) | Where-Object { $_ }
            $status, $detail, $fix = 'Review', "Grant: $($what -join ', ')", 'Exclude the account, or confirm this policy cannot stop it signing in (device, location, or MFA conditions).'
        }

        if ($p.state -ne 'enabled') {
            $fix = if ($status -eq 'Ready') { 'Safe to turn on for this account.' } else { "Before turning it on: $fix" }
            & $row 'Info' "CA: $($p.displayName)" "Report-only. If turned on: $detail" $fix
            continue
        }
        $applied++
        & $row $status "CA: $($p.displayName)" "Applies. $detail" $fix
    }
    if ($applied -eq 0 -and $script:CaPolicies) { & $row 'Ready' 'Conditional Access' 'No enabled policy applies' '' }
}

#endregion

#region PDF report

function ConvertTo-HtmlText([string]$Text) { [System.Net.WebUtility]::HtmlEncode($Text) }

function Get-ResultClass([string]$Status) {
    if ($Status -in 'Match', 'Covered', 'Ready') { return 'ok' }
    if ($Status -in 'Missing', 'Weaker', 'Gap', 'Warning', 'Review') { return 'diff' }
    'info'
}

function New-ReportHtml {
    param($Rows, [string[]]$BreakGlass, [string]$Reference, [string]$TenantName, [string]$TenantId,
        [string[]]$AreasChecked, [string[]]$NotChecked, [string]$CsvName)

    $areaNames = @{ EntraRoles = 'Entra roles'; AzureRbac = 'Azure RBAC'; Billing = 'Billing'; Exchange = 'Exchange'
        Ownership = 'Ownership'; Readiness = 'Sign-in readiness' }
    $e = { param($t) ConvertTo-HtmlText $t }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append(@"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Break-glass access comparison</title><style>
@page { size: letter landscape; margin: 0.45in; }
body { font-family: 'Segoe UI', Arial, sans-serif; font-size: 8.5pt; color: #1f2933; margin: 0; }
header { border-bottom: 3px solid #3271CC; padding-bottom: 6px; margin-bottom: 10px; }
h1 { font-size: 17pt; color: #3271CC; margin: 0 0 2px 0; }
h2 { font-size: 12.5pt; color: #3271CC; margin: 16px 0 6px 0; page-break-after: avoid; }
.meta { color: #5A6270; font-size: 8.5pt; }
.conf { float: right; color: #A4262C; font-weight: 600; font-size: 8pt; letter-spacing: .5px; }
.legend span, .pill { display: inline-block; padding: 1px 7px; border-radius: 9px; font-weight: 600; font-size: 7.5pt; }
.legend span { margin-right: 6px; }
.ok { background: #E6F4EA; color: #1E7B34; } .diff { background: #FFF4CE; color: #7A5600; }
.notchecked { background: #FDE7E9; color: #A4262C; } .info { background: #EEF0F3; color: #5A6270; }
.tiles { display: flex; gap: 8px; margin: 4px 0 8px 0; }
.tile { flex: 1; border-radius: 6px; padding: 6px 10px; }
.tile b { display: block; font-size: 16pt; }
table { width: 100%; border-collapse: collapse; table-layout: fixed; }
th { text-align: left; background: #5A6270; color: #fff; font-weight: 600; padding: 4px 5px; }
td { padding: 3px 5px; border-bottom: 1px solid #e3e6ea; vertical-align: top; word-wrap: break-word; overflow-wrap: anywhere; }
tr { page-break-inside: avoid; }
tr.ok td:first-child { border-left: 4px solid #2E9E4A; } tr.diff td:first-child { border-left: 4px solid #E0A800; }
tr.info td:first-child { border-left: 4px solid #A0A7B1; }
.fix { color: #3d4550; font-family: Consolas, monospace; font-size: 7.5pt; }
ul.nc { margin: 0; padding: 0; list-style: none; }
ul.nc li { background: #FDE7E9; color: #7d1d22; border-left: 4px solid #A4262C; padding: 4px 8px; margin-bottom: 3px; }
footer { margin-top: 12px; color: #5A6270; font-size: 7.5pt; border-top: 1px solid #e3e6ea; padding-top: 4px; }
</style></head><body>
"@)
    [void]$sb.Append("<header><span class='conf'>CONFIDENTIAL</span><h1>Break-glass access comparison</h1><div class='meta'>")
    [void]$sb.Append("Tenant: $(& $e $TenantName) ($(& $e $TenantId)) &nbsp;|&nbsp; Reference account: $(& $e $Reference) &nbsp;|&nbsp; ")
    [void]$sb.Append("Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm') &nbsp;|&nbsp; Areas checked: $(& $e (($AreasChecked | ForEach-Object { $areaNames[$_] }) -join ', '))</div>")
    [void]$sb.Append("<div class='legend' style='margin-top:6px'><span class='ok'>Green: matches the reference account, or ready</span>")
    [void]$sb.Append("<span class='diff'>Yellow: does not match, or needs attention</span><span class='notchecked'>Red: not checked</span>")
    [void]$sb.Append("<span class='info'>Grey: for information, no action needed</span></div></header>")

    foreach ($bg in $BreakGlass) {
        $mine = @($Rows | Where-Object Account -eq $bg)
        $ok = @($mine | Where-Object { (Get-ResultClass $_.Status) -eq 'ok' }).Count
        $diff = @($mine | Where-Object { (Get-ResultClass $_.Status) -eq 'diff' }).Count
        $info = @($mine | Where-Object { (Get-ResultClass $_.Status) -eq 'info' }).Count
        [void]$sb.Append("<h2>$(& $e $bg)</h2><div class='tiles'>")
        [void]$sb.Append("<div class='tile ok'><b>$ok</b>Match, covered or ready</div>")
        [void]$sb.Append("<div class='tile diff'><b>$diff</b>Does not match or needs attention</div>")
        [void]$sb.Append("<div class='tile notchecked'><b>$($NotChecked.Count)</b>Not checked (listed at the end)</div>")
        [void]$sb.Append("<div class='tile info'><b>$info</b>For information</div></div>")
        [void]$sb.Append("<table><colgroup><col style='width:8%'><col style='width:9%'><col style='width:17%'><col style='width:20%'><col style='width:16%'><col style='width:30%'></colgroup>")
        [void]$sb.Append('<thead><tr><th>Result</th><th>Area</th><th>Item</th><th>Scope</th><th>Detail</th><th>Fix</th></tr></thead>')
        foreach ($r in $mine) {
            $cls = Get-ResultClass $r.Status
            $detail = if ($r.AccountDetail) { $r.AccountDetail } else { $r.ReferenceDetail }
            $area = if ($areaNames[$r.Area]) { $areaNames[$r.Area] } else { $r.Area }
            [void]$sb.Append("<tr class='$cls'><td><span class='pill $cls'>$(& $e $r.Status)</span></td><td>$(& $e $area)</td>")
            [void]$sb.Append("<td>$(& $e $r.Item)</td><td>$(& $e $r.Scope)</td><td>$(& $e $detail)</td><td class='fix'>$(& $e $r.Fix)</td></tr>")
        }
        [void]$sb.Append('</table>')
    }

    [void]$sb.Append("<h2>Not checked</h2><ul class='nc'>")
    foreach ($n in $NotChecked) { [void]$sb.Append("<li>$(& $e $n)</li>") }
    [void]$sb.Append('</ul>')
    [void]$sb.Append("<footer>Generated by Compare-AdminAccess.ps1 v$ScriptVersion (read-only; nothing was changed). Every row, including object IDs: $(& $e $CsvName)</footer></body></html>")
    $sb.ToString()
}

function Convert-HtmlToPdf([string]$HtmlPath, [string]$PdfPath) {
    $edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $edge) { return $false }
    # a throwaway profile keeps headless Edge from attaching to an Edge window that is already open
    $profileDir = Join-Path ([IO.Path]::GetTempPath()) "Compare-AdminAccess-Edge-$PID"
    Remove-Item -LiteralPath $PdfPath -ErrorAction SilentlyContinue
    $uri = ([uri](Resolve-Path -LiteralPath $HtmlPath).Path).AbsoluteUri
    $argLine = "--headless=new --disable-gpu --no-first-run --no-pdf-header-footer --print-to-pdf-no-header " +
        "--user-data-dir=`"$profileDir`" --print-to-pdf=`"$PdfPath`" `"$uri`""
    # Edge prints "N bytes written to file" to the console; send its output to throwaway files instead
    $outLog = "$profileDir-out.txt"
    $errLog = "$profileDir-err.txt"
    try {
        Start-Process -FilePath $edge -ArgumentList $argLine -Wait -WindowStyle Hidden `
            -RedirectStandardOutput $outLog -RedirectStandardError $errLog
    }
    finally { Remove-Item -LiteralPath $profileDir, $outLog, $errLog -Recurse -Force -ErrorAction SilentlyContinue }
    Test-Path -LiteralPath $PdfPath
}

#endregion

#region Main

$connectedGraph = $false
$connectedAz = $false
$connectedExo = $false

try {
    if ($BreakGlassUpn -contains $ReferenceUpn) { throw 'ReferenceUpn must not also appear in BreakGlassUpn.' }

    # Exchange runs in a child PowerShell process: ExchangeOnlineManagement ships a different version of
    # the MSAL sign-in library than Microsoft.Graph and Az, and the two cannot load in one process
    if ($Area -contains 'Exchange') {
        $exoScript = Join-Path ([IO.Path]::GetTempPath()) "Compare-AdminAccess-Exo-$PID.ps1"
        $exoJson = Join-Path ([IO.Path]::GetTempPath()) "Compare-AdminAccess-Exo-$PID.json"
        try {
            if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) { throw 'Module ExchangeOnlineManagement is not installed.' }
            Set-Content -LiteralPath $exoScript -Encoding utf8 -Value @'
param([string]$Upn, [string]$OutFile)
$ErrorActionPreference = 'Stop'
Import-Module ExchangeOnlineManagement
$c = @{ ShowBanner = $false; UserPrincipalName = $Upn }
if ((Get-Command Connect-ExchangeOnline).Parameters.ContainsKey('DisableWAM')) { $c.DisableWAM = $true }
Connect-ExchangeOnline @c
try {
    $rows = foreach ($rg in @(Get-RoleGroup -ResultSize Unlimited)) {
        foreach ($m in @(Get-RoleGroupMember -Identity $rg.Identity -ResultSize Unlimited)) {
            [pscustomobject]@{ RoleGroup = $rg.Name; ObjectId = $m.ExternalDirectoryObjectId }
        }
    }
    ConvertTo-Json -InputObject @($rows) -Depth 3 | Set-Content -LiteralPath $OutFile -Encoding utf8
}
finally { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
'@
            Write-Host 'Connecting to Exchange Online (separate PowerShell process)...' -ForegroundColor Cyan
            & (Get-Process -Id $PID).Path -NoProfile -File $exoScript -Upn $ReferenceUpn -OutFile $exoJson
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $exoJson)) { throw "the Exchange process exited with code $LASTEXITCODE." }
            $script:ExoMembership = @(Get-Content -LiteralPath $exoJson -Raw | ConvertFrom-Json)
            Write-Host "  Read $($script:ExoMembership.Count) role group memberships." -ForegroundColor Gray
            Add-Note 'Exchange: Global Administrator gets Organization Management through a linked admin group, which is not listed as membership.'
        }
        catch {
            Write-Warning "Exchange Online sign-in failed, so Exchange role groups are skipped: $($_.Exception.Message)"
            Add-Note 'Exchange role groups were not compared: the Exchange Online sign-in failed.'
            $Area = @($Area | Where-Object { $_ -ne 'Exchange' })
        }
        finally { Remove-Item -LiteralPath $exoScript, $exoJson -ErrorAction SilentlyContinue }
    }

    # Graph sign-in (read-only scopes)
    $ctx = Get-MgContext
    $missingScopes = @($GraphScopes | Where-Object { $ctx.Scopes -notcontains $_ })
    if (-not $ctx -or $missingScopes -or ($TenantId -and $ctx.TenantId -ne $TenantId)) {
        Write-Host "Connecting to Microsoft Graph with: $($GraphScopes -join ', ')" -ForegroundColor Cyan
        $connect = @{ Scopes = $GraphScopes; NoWelcome = $true }
        if ($TenantId) { $connect.TenantId = $TenantId }
        Connect-MgGraph @connect
        $connectedGraph = $true
        $ctx = Get-MgContext
    }
    $tid = $ctx.TenantId
    $tenantName = $tid
    try { $tenantName = @(Invoke-GraphGet "$G/organization?`$select=displayName")[0].displayName } catch { }
    Write-Host "Signed in to Graph as $($ctx.Account), tenant $tid" -ForegroundColor Gray

    # Accounts
    $accounts = [ordered]@{}
    foreach ($upn in @($ReferenceUpn) + $BreakGlassUpn) {
        $accounts[$upn] = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
            -Uri "$G/users/$([uri]::EscapeDataString($upn))?`$select=id,userPrincipalName,displayName,accountEnabled,onPremisesSyncEnabled,passwordPolicies"
    }
    if ($BreakGlassUpn.Count -lt 2) { Add-Note 'Microsoft recommends at least two break-glass accounts.' }

    if ($Area -contains 'EntraRoles' -or $Area -contains 'Readiness') {
        $script:RoleDefs = @{}
        foreach ($d in @(Invoke-GraphGet "$G/roleManagement/directory/roleDefinitions?`$select=id,displayName,templateId")) {
            $script:RoleDefs[$d.id] = $d
            if ($d.templateId) { $script:RoleDefs[$d.templateId] = $d }
        }
    }

    # Azure and billing sign-in
    if ($Area -contains 'AzureRbac' -or $Area -contains 'Billing') {
        foreach ($m in 'Az.Accounts', 'Az.Resources') {
            if (-not (Get-Module -ListAvailable -Name $m)) { throw "Module $m is required for -Area AzureRbac/Billing. Install-Module $m, or leave those areas out." }
        }
        $azCtx = Get-AzContext
        if (-not $azCtx -or $azCtx.Tenant.Id -ne $tid) {
            Write-Host 'Connecting to Azure...' -ForegroundColor Cyan
            # skip the subscription picker; every subscription is checked anyway
            Update-AzConfig -LoginExperienceV2 Off -Scope Process -WarningAction SilentlyContinue | Out-Null
            Connect-AzAccount -Tenant $tid -WarningAction SilentlyContinue | Out-Null
            $connectedAz = $true
        }
        Write-Host "Signed in to Azure as $((Get-AzContext).Account.Id)" -ForegroundColor Gray
    }

    if ($Area -contains 'AzureRbac') {
        $script:SubNames = @{}
        $script:MgNames = @{}
        $script:AzureScopes = [System.Collections.Generic.List[string]]::new()
        try {
            foreach ($mg in @(Get-AzManagementGroup -ErrorAction Stop)) {
                $script:MgNames[$mg.Name] = $mg.DisplayName
                $script:AzureScopes.Add("/providers/Microsoft.Management/managementGroups/$($mg.Name)")
            }
        }
        catch { Add-Note 'Management groups could not be listed; only subscription scopes were checked.' }
        $subs = @(Get-AzSubscription -TenantId $tid -WarningAction SilentlyContinue | Where-Object State -eq 'Enabled')
        foreach ($s in $subs) {
            $script:SubNames[$s.Id] = $s.Name
            $script:AzureScopes.Add("/subscriptions/$($s.Id)")
        }
        Add-Note ("Azure: checked {0} management group(s) and {1} subscription(s) visible to {2}." -f $script:MgNames.Count, $subs.Count, (Get-AzContext).Account.Id)
    }

    if ($Area -contains 'Billing') {
        $script:BillingAssignments = [System.Collections.Generic.List[object]]::new()
        $billingAccounts = @()
        try { $billingAccounts = @(Invoke-ArmGet '/providers/Microsoft.Billing/billingAccounts?api-version=2024-04-01') }
        catch { Add-Note "Billing accounts could not be listed: $($_.Exception.Message)" }
        foreach ($ba in $billingAccounts) {
            $type = $ba.properties.agreementType
            if ($type -eq 'MicrosoftOnlineServicesProgram') {
                Add-Note "Billing account '$($ba.properties.displayName)' is pay-as-you-go: its Account administrator can't be listed here. Check Cost Management + Billing."
                continue
            }
            $scopes = @([pscustomobject]@{ Id = $ba.id; Name = "$($ba.properties.displayName) ($type)" })
            if ($type -eq 'MicrosoftCustomerAgreement') {
                try {
                    foreach ($bp in @(Invoke-ArmGet "$($ba.id)/billingProfiles?api-version=2024-04-01")) {
                        $scopes += [pscustomobject]@{ Id = $bp.id; Name = "Billing profile: $($bp.properties.displayName)" }
                    }
                }
                catch { Add-Note "Billing profiles of '$($ba.properties.displayName)' could not be listed." }
            }
            foreach ($sc in $scopes) {
                $done = $false
                foreach ($api in '2024-04-01', '2019-10-01-preview') {
                    try {
                        foreach ($a in @(Invoke-ArmGet "$($sc.Id)/billingRoleAssignments?api-version=$api")) {
                            $script:BillingAssignments.Add([pscustomobject]@{ Assignment = $a; ScopeId = $sc.Id; ScopeName = $sc.Name; ApiVersion = $api })
                        }
                        $done = $true
                        break
                    }
                    catch { }
                }
                if (-not $done) { Add-Note "Billing role assignments not readable at: $($sc.Name)" }
            }
        }
    }

    if ($Area -contains 'Readiness') {
        $script:CaPolicies = @(Invoke-GraphGet "$G/identity/conditionalAccess/policies")
        try { $script:AdminSspr = [bool](Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri "$G/policies/authorizationPolicy").allowedToUseSSPR }
        catch { $script:AdminSspr = $null; Add-Note "Admin password reset setting could not be read: $($_.Exception.Message)" }
    }

    # Collect
    $items = @{}
    foreach ($upn in $accounts.Keys) {
        $u = $accounts[$upn]
        Write-Host "Collecting access for $upn" -ForegroundColor Cyan
        $list = [System.Collections.Generic.List[object]]::new()
        if ($Area -contains 'EntraRoles' -or $Area -contains 'Readiness') { foreach ($i in @(Get-EntraRoleItem $u)) { $list.Add($i) } }
        if ($Area -contains 'AzureRbac') { foreach ($i in @(Get-AzureRbacItem $u)) { $list.Add($i) } }
        if ($Area -contains 'Billing') { foreach ($i in @(Get-BillingItem $u)) { $list.Add($i) } }
        if ($Area -contains 'Exchange') { foreach ($i in @(Get-ExchangeItem $u)) { $list.Add($i) } }
        if ($Area -contains 'Ownership') { foreach ($i in @(Get-OwnershipItem $u)) { $list.Add($i) } }
        $items[$upn] = $list
    }

    # Compare
    $compareAreas = @($Area | Where-Object { $_ -ne 'Readiness' })
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($bg in $BreakGlassUpn) {
        $u = $accounts[$bg]
        $ref = @($items[$ReferenceUpn] | Where-Object { $compareAreas -contains $_.Area })
        $cand = @($items[$bg] | Where-Object { $compareAreas -contains $_.Area })
        foreach ($r in @(Compare-AccessItem $ref $cand $bg $u.id)) { $rows.Add($r) }
        if ($Area -contains 'Readiness') {
            foreach ($r in @(Get-ReadinessRow $u @($items[$bg] | Where-Object Area -eq 'EntraRoles') $bg)) { $rows.Add($r) }
        }
    }

    # Report
    $order = @{ Gap = 0; Missing = 1; Weaker = 2; Warning = 3; Review = 4; Info = 5; Extra = 6; Ready = 7; Covered = 8; Match = 9 }
    $sorted = $rows | Sort-Object Account, { $order[$_.Status] }, Area, Item
    $sorted | Export-Csv -LiteralPath $OutputPath -Encoding utf8

    foreach ($bg in $BreakGlassUpn) {
        $mine = @($sorted | Where-Object Account -eq $bg)
        Write-Host ''
        Write-Host "=== $bg compared with $ReferenceUpn ===" -ForegroundColor White
        $counts = $mine | Group-Object Status | Sort-Object { $order[$_.Name] } | ForEach-Object { "$($_.Name) $($_.Count)" }
        Write-Host ("  " + ($counts -join '  |  ')) -ForegroundColor Gray
        $action = @($mine | Where-Object { $_.Status -in 'Gap', 'Missing', 'Weaker', 'Warning', 'Review' })
        if ($action) {
            $colors = @{ Gap = 'Red'; Missing = 'Red'; Weaker = 'Yellow'; Warning = 'Yellow'; Review = 'Yellow' }
            foreach ($a in $action) {
                $detail = if ($a.AccountDetail) { $a.AccountDetail } else { $a.ReferenceDetail }
                $where = if ($a.Scope) { " @ $($a.Scope)" } else { '' }
                Write-Host ("  [{0}] {1}: {2}{3}" -f $a.Status, $a.Area, $a.Item, $where) -ForegroundColor $colors[$a.Status]
                if ($detail -and $a.Area -eq 'Readiness') { Write-Host "      $detail" -ForegroundColor Gray }
                if ($a.Fix) { Write-Host "      Fix: $($a.Fix)" -ForegroundColor Gray }
            }
        }
        else {
            Write-Host '  Nothing missing: this account matches the reference in every area checked.' -ForegroundColor Green
        }
    }

    if ($script:Notes.Count) {
        Write-Host ''
        Write-Host 'Run notes (what this comparison could not cover):' -ForegroundColor Yellow
        foreach ($n in $script:Notes) { Write-Host "  - $n" -ForegroundColor Yellow }
    }
    Write-Host ''
    Write-Host "Full report: $OutputPath" -ForegroundColor Cyan

    if (-not $NoPdf) {
        $allAreas = 'EntraRoles', 'AzureRbac', 'Billing', 'Exchange', 'Ownership', 'Readiness'
        $notChecked = [System.Collections.Generic.List[string]]::new()
        foreach ($a in $allAreas | Where-Object { $Area -notcontains $_ }) {
            $why = if ($RequestedArea -contains $a) { 'selected, but its sign-in or collection failed' } else { 'not selected for this run' }
            $notChecked.Add("$a`: $why.")
        }
        foreach ($n in $script:Notes) { $notChecked.Add($n) }
        foreach ($n in 'Azure PIM-eligible role assignments.', 'Power Platform and Dataverse environment roles.',
            'Purview and eDiscovery role groups.', 'Services outside the tenant: Azure DevOps, Partner Center, Visual Studio subscriptions, domain registrar.') {
            $notChecked.Add("Never compared by this script: $n")
        }
        $htmlPath = [IO.Path]::ChangeExtension($OutputPath, '.html')
        $pdfPath = [IO.Path]::ChangeExtension($OutputPath, '.pdf')
        $html = New-ReportHtml -Rows $sorted -BreakGlass $BreakGlassUpn -Reference $ReferenceUpn -TenantName $tenantName -TenantId $tid `
            -AreasChecked $Area -NotChecked $notChecked -CsvName (Split-Path $OutputPath -Leaf)
        Set-Content -LiteralPath $htmlPath -Value $html -Encoding utf8
        if (Convert-HtmlToPdf $htmlPath $pdfPath) {
            Remove-Item -LiteralPath $htmlPath -ErrorAction SilentlyContinue
            Write-Host "PDF summary: $pdfPath" -ForegroundColor Cyan
        }
        else {
            Write-Warning "Microsoft Edge was not found or could not print, so no PDF was made. Open the HTML summary and print it to PDF: $htmlPath"
        }
    }

    if ($PassThru) { $sorted }
}
finally {
    if ($connectedExo) { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
    if ($connectedAz) { Disconnect-AzAccount -ErrorAction SilentlyContinue | Out-Null }
    if ($connectedGraph) { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null }
}

#endregion
