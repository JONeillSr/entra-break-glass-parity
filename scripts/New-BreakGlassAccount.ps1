<#
.SYNOPSIS
    Creates a cloud-only Microsoft Entra break-glass (emergency access) account with permanent
    Global Administrator, adds it to the emergency access group, and issues a one-time
    Temporary Access Pass to register its FIDO2 security keys.

.DESCRIPTION
    Run it once per break-glass account, from a privileged access workstation (PAW), as a
    Privileged Role Administrator or Global Administrator. Each step checks what already exists
    first, so running it again on an existing account only fills in what is missing.

    1. Signs in to Microsoft Graph in a browser window (no device code flow).
    2. Creates the user on the tenant's .onmicrosoft.com domain, cloud-only, with a random
       64-character password that is never displayed or stored. Nobody knows it, so the
       account signs in with its FIDO2 keys only. The password never expires.
    3. Creates the emergency access group if it does not exist (security group, assigned
       membership) and adds the account. Exclude this group from Conditional Access policies
       that could lock the account out, and target it with a policy that requires
       phishing-resistant MFA.
    4. Assigns Global Administrator as a permanent, active directory role assignment at
       tenant scope. Not PIM-eligible: an emergency is the wrong time to depend on activation.
    5. Issues a one-time Temporary Access Pass (default 60 minutes) and prints it once. Use it
       at https://mysignins.microsoft.com/security-info to register two FIDO2 security keys.
    6. Prints the steps that stay manual: Owner at the Tenant Root Group (Azure), Billing
       account owner on each billing account, the Conditional Access policy, and a run of
       Compare-AdminAccess.ps1 to prove the account matches the original administrator.

    WHAT IT DOES NOT DO:
    Azure role assignments and billing roles are left to you, with the exact commands and
    portal paths printed at the end. They need elevated access or billing owner rights that
    the account running this script may not have, and loading the Az modules in the same
    session as Microsoft Graph can break the Graph sign-in.

    SAFETY:
    Every change supports -WhatIf and asks for confirmation. The Temporary Access Pass is the
    only secret the script shows; it works once and expires.

.PARAMETER UserPrincipalName
    The new account's UPN. Must end in .onmicrosoft.com so the account doesn't depend on a
    custom domain, federation, or DNS. Example: bg01@somedomainsomewhere.onmicrosoft.com.

.PARAMETER DisplayName
    Display name. Default: "Break Glass" plus the part of the UPN before the @.

.PARAMETER GroupName
    The emergency access group to create or reuse. Default: EmergencyAccess.

.PARAMETER RoleAssignableGroup
    Creates the group as role-assignable (isAssignableToRole), so only Privileged Role
    Administrators and Global Administrators can change its membership. Applies only when the
    script creates the group.

.PARAMETER UsageLocation
    Two-letter country code for the account. Default: US.

.PARAMETER TapLifetimeMinutes
    Lifetime of the Temporary Access Pass, 10 to 480 minutes. Default: 60.

.PARAMETER NoTap
    Skips the Temporary Access Pass, for an account whose keys are already registered.

.EXAMPLE
    .\New-BreakGlassAccount.ps1 -UserPrincipalName bg01@somedomainsomewhere.onmicrosoft.com -WhatIf

    Shows what would be created and assigned without changing anything.

.EXAMPLE
    .\New-BreakGlassAccount.ps1 -UserPrincipalName bg01@somedomainsomewhere.onmicrosoft.com -RoleAssignableGroup

    Creates the account and a role-assignable EmergencyAccess group, assigns Global
    Administrator, and prints a Temporary Access Pass for registering its FIDO2 keys.

.EXAMPLE
    .\New-BreakGlassAccount.ps1 -UserPrincipalName bg02@somedomainsomewhere.onmicrosoft.com -NoTap

    Checks the second account, adds whatever is missing, and issues no pass.

.NOTES
    Script Name  : New-BreakGlassAccount.ps1
    Version      : 1.0.1
    Author       : John O'Neill Sr.
    Company      : Azure Innovators
    Website      : https://www.azureinnovators.com
    Blog         : https://azureinnovators.com/blog

    Prerequisites:
    - PowerShell 7 or later and the Microsoft.Graph.Authentication module
    - Privileged Role Administrator (or Global Administrator), plus User Administrator and
      Authentication Policy Administrator if your account doesn't hold Global Administrator
    - Graph delegated scopes (requested at sign-in): User.ReadWrite.All, Group.ReadWrite.All,
      RoleManagement.ReadWrite.Directory, UserAuthenticationMethod.ReadWrite.All
    - Temporary Access Pass enabled in Authentication methods policy for the account (or
      the emergency access group)
    - Run from a privileged access workstation; test in a nonproduction tenant first
    - Afterwards, remove the Graph consent this sign-in added: Remove-GraphConsentGrant.ps1

    Change Log:
    v1.0.1 - 2026-12-04 - The Temporary Access Pass warning now gives the current Entra admin
                          center guidance (search for Authentication methods); the
                          Protection menu it named no longer exists.
    v1.0.0 - 2026-12-04 - Initial release.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.onmicrosoft\.com$')]
    [string]$UserPrincipalName,
    [string]$DisplayName,
    [string]$GroupName = 'EmergencyAccess',
    [switch]$RoleAssignableGroup,
    [ValidatePattern('^[A-Za-z]{2}$')]
    [string]$UsageLocation = 'US',
    [ValidateRange(10, 480)]
    [int]$TapLifetimeMinutes = 60,
    [switch]$NoTap
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$GlobalAdminRoleId = '62e90394-69f5-4237-9190-012177145e10'   # Global Administrator template ID, same in every tenant
$Graph = 'https://graph.microsoft.com/v1.0'
if (-not $DisplayName) { $DisplayName = "Break Glass $($UserPrincipalName.Split('@')[0])" }

function New-RandomPassword([int]$Length = 64) {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&*+-=?@^_~'.ToCharArray()
    $bytes = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes($Length)
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}

function Invoke-Graph([string]$Method, [string]$Path, $Body) {
    $p = @{ Method = $Method; Uri = "$Graph$Path"; OutputType = 'PSObject' }
    if ($null -ne $Body) { $p.Body = ($Body | ConvertTo-Json -Depth 5); $p.ContentType = 'application/json' }
    Invoke-MgGraphRequest @p
}

function Get-GraphPaged([string]$Path) {
    $uri = "$Graph$Path"
    while ($uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject
        foreach ($v in @($page.value)) { $v }
        $uri = if ($page.PSObject.Properties['@odata.nextLink']) { $page.'@odata.nextLink' } else { $null }
    }
}

#region Connect
$scopes = @('User.ReadWrite.All', 'Group.ReadWrite.All', 'RoleManagement.ReadWrite.Directory',
    'UserAuthenticationMethod.ReadWrite.All')
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
$ctx = Get-MgContext
if (-not $ctx -or @($scopes | Where-Object { $_ -notin $ctx.Scopes }).Count -gt 0) {
    Write-Host "Connecting to Microsoft Graph with: $($scopes -join ', ')" -ForegroundColor Cyan
    Connect-MgGraph -Scopes $scopes -NoWelcome
    $ctx = Get-MgContext
}
$tenantId = $ctx.TenantId
#endregion

#region Domain check
$domain = $UserPrincipalName.Split('@')[1]
$domains = @((Invoke-Graph GET '/domains?$select=id,isInitial,isVerified').value)
if (-not @($domains | Where-Object { $_.id -eq $domain -and $_.isVerified })) {
    $initial = @($domains | Where-Object { $_.isInitial }) | Select-Object -First 1
    throw "$domain is not a verified domain in this tenant. Use the tenant's initial domain: $($initial.id)"
}
#endregion

#region 1. User
$user = $null
try {
    $user = Invoke-Graph GET "/users/$([uri]::EscapeDataString($UserPrincipalName))?`$select=id,userPrincipalName,accountEnabled,onPremisesSyncEnabled"
} catch {
    if ($_.Exception.Message -notmatch 'NotFound|404|does not exist') { throw }
}
if ($user) {
    Write-Host "User $UserPrincipalName already exists ($($user.id))." -ForegroundColor DarkGray
    if ($user.onPremisesSyncEnabled) { Write-Warning "$UserPrincipalName is synced from on-premises. A break-glass account must be cloud-only; create a new one." }
    if (-not $user.accountEnabled) { Write-Warning "$UserPrincipalName is disabled. Enable it before you rely on it." }
} elseif ($PSCmdlet.ShouldProcess($UserPrincipalName, 'Create cloud-only user with an unknown random password')) {
    $body = @{
        accountEnabled    = $true
        displayName       = $DisplayName
        mailNickname      = ($UserPrincipalName.Split('@')[0] -replace '[^A-Za-z0-9]', '')
        userPrincipalName = $UserPrincipalName
        usageLocation     = $UsageLocation.ToUpper()
        passwordPolicies  = 'DisablePasswordExpiration'
        passwordProfile   = @{ password = (New-RandomPassword); forceChangePasswordNextSignIn = $false }
    }
    $user = Invoke-Graph POST '/users' $body
    $body = $null
    Write-Host "Created $UserPrincipalName ($($user.id)). Its password was never shown and is not stored." -ForegroundColor Green
}
#endregion

#region 2. Emergency access group
$filter = [uri]::EscapeDataString("displayName eq '$($GroupName -replace "'", "''")'")
$group = @((Invoke-Graph GET "/groups?`$filter=$filter&`$select=id,displayName,securityEnabled,isAssignableToRole").value) |
    Select-Object -First 1
if (-not $group -and $PSCmdlet.ShouldProcess($GroupName, 'Create security group (assigned membership)')) {
    $gBody = @{
        displayName     = $GroupName
        description     = 'Break-glass accounts. Excluded from Conditional Access policies that could lock them out.'
        mailEnabled     = $false
        mailNickname    = ($GroupName -replace '[^A-Za-z0-9]', '')
        securityEnabled = $true
    }
    if ($RoleAssignableGroup) { $gBody.isAssignableToRole = $true }
    $group = Invoke-Graph POST '/groups' $gBody
    Write-Host "Created group $GroupName ($($group.id))." -ForegroundColor Green
}
if ($group -and $user) {
    $memberIds = @(Get-GraphPaged "/groups/$($group.id)/members?`$select=id" | ForEach-Object { $_.id })
    if ($user.id -in $memberIds) {
        Write-Host "$UserPrincipalName is already in $GroupName." -ForegroundColor DarkGray
    } elseif ($PSCmdlet.ShouldProcess("$UserPrincipalName -> $GroupName", 'Add group member')) {
        Invoke-Graph POST "/groups/$($group.id)/members/`$ref" @{ '@odata.id' = "$Graph/directoryObjects/$($user.id)" } | Out-Null
        Write-Host "Added $UserPrincipalName to $GroupName." -ForegroundColor Green
    }
}
#endregion

#region 3. Global Administrator, permanent and active
if ($user) {
    $f = [uri]::EscapeDataString("principalId eq '$($user.id)' and roleDefinitionId eq '$GlobalAdminRoleId'")
    $existing = @((Invoke-Graph GET "/roleManagement/directory/roleAssignments?`$filter=$f").value |
        Where-Object { $_.directoryScopeId -eq '/' })
    if ($existing) {
        Write-Host "$UserPrincipalName already holds Global Administrator (active, tenant scope)." -ForegroundColor DarkGray
    } elseif ($PSCmdlet.ShouldProcess($UserPrincipalName, 'Assign Global Administrator (permanent, active, tenant scope)')) {
        Invoke-Graph POST '/roleManagement/directory/roleAssignments' @{
            '@odata.type'    = '#microsoft.graph.unifiedRoleAssignment'
            principalId      = $user.id
            roleDefinitionId = $GlobalAdminRoleId
            directoryScopeId = '/'
        } | Out-Null
        Write-Host "Assigned Global Administrator to $UserPrincipalName." -ForegroundColor Green
    }
}
#endregion

#region 4. Temporary Access Pass
if ($user -and -not $NoTap -and $PSCmdlet.ShouldProcess($UserPrincipalName, "Issue a one-time Temporary Access Pass ($TapLifetimeMinutes minutes)")) {
    try {
        $tap = Invoke-Graph POST "/users/$($user.id)/authentication/temporaryAccessPassMethods" @{
            lifetimeInMinutes = $TapLifetimeMinutes
            isUsableOnce      = $true
        }
        Write-Host "`nTemporary Access Pass for $UserPrincipalName (one use, $TapLifetimeMinutes minutes):" -ForegroundColor Yellow
        Write-Host "    $($tap.temporaryAccessPass)" -ForegroundColor Yellow
        Write-Host "Don't save it or send it anywhere. Use it now, in an InPrivate window, at https://mysignins.microsoft.com/security-info" -ForegroundColor Yellow
        $tap = $null
    } catch {
        Write-Warning "Couldn't issue a Temporary Access Pass: $($_.Exception.Message) Enable Temporary Access Pass in the Authentication methods policy (search the Entra admin center for 'Authentication methods'), for this account or $GroupName, then run again."
    }
}
#endregion

#region Next steps
$rootMg = "/providers/Microsoft.Management/managementGroups/$tenantId"
$oid = if ($user) { $user.id } else { '<object ID>' }
Write-Host @"

NEXT STEPS FOR $UserPrincipalName
 1. Register two FIDO2 security keys (passkeys) with the Temporary Access Pass, one kept
    off-site. Sign out and test each key on its own.
 2. Azure: Owner at the Tenant Root Group covers every subscription below it. From a
    session signed in with elevated access (Cloud Shell works):
      New-AzRoleAssignment -ObjectId $oid ``
          -RoleDefinitionName Owner -Scope '$rootMg'
 3. Billing: Cost Management + Billing > the billing ACCOUNT (not a billing profile) >
    Access control (IAM) > Add > Billing account owner. Repeat for every billing account.
 4. Conditional Access: target $GroupName with a policy that requires the
    Phishing-resistant MFA authentication strength. Start in Report-only, confirm the
    sign-in succeeds, then turn it on.
 5. Prove it: .\Compare-AdminAccess.ps1 -ReferenceUpn <original admin> -BreakGlassUpn $UserPrincipalName
 6. Remove the Graph consent this run added: .\Remove-GraphConsentGrant.ps1
"@ -ForegroundColor Cyan
#endregion
