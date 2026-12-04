# Entra ID Break-Glass Parity

PowerShell tools for building Microsoft Entra break-glass (emergency access) accounts and
proving they can do everything the account that created your tenant can.

Global Administrator covers Entra ID and Microsoft 365. It doesn't cover Azure subscriptions,
Microsoft Customer Agreement billing, or root elevated access, and the account that signed up
for the tenant usually holds all three. These scripts create the accounts, compare them with
the original administrator, and clean up the Graph consent the work leaves behind.

The full walkthrough is in the Azure Innovators article
[Global Admin Isn't Everything: Giving Break-Glass Accounts What the Tenant Creator Had](https://www.azureinnovators.com/blog/).

**Test everything in a nonproduction tenant first. Run every script from a privileged access
workstation (PAW).**

## What's here

| Script | What it does | Run as | Changes anything? |
|---|---|---|---|
| `scripts/New-BreakGlassAccount.ps1` | Creates a cloud-only `.onmicrosoft.com` account with an unknown random password, adds it to the emergency access group, assigns permanent active Global Administrator, issues a one-use Temporary Access Pass, and prints the manual Azure and billing steps | Privileged Role Administrator or Global Administrator | Yes. Supports `-WhatIf` and asks for confirmation |
| `scripts/Compare-AdminAccess.ps1` | Compares the original administrator with each break-glass account: Entra roles, Azure RBAC, billing roles, Exchange role groups, ownership, and sign-in readiness (FIDO2 keys, password reset scope, password expiry, Conditional Access). Writes a CSV and a color-coded PDF | The original administrator, or an account that can read everything it holds | No. Read-only |
| `scripts/Remove-GraphConsentGrant.ps1` | Removes the delegated consent grants that Microsoft Graph PowerShell and Graph Explorer collect, for you, other users, or tenant-wide | Cloud Application Administrator or Privileged Role Administrator | Yes. Supports `-WhatIf` and asks for confirmation |

## Requirements

- PowerShell 7 or later
- `Microsoft.Graph.Authentication` (all scripts)
- `Az.Accounts` and `Az.Resources` (Compare-AdminAccess Azure and billing areas)
- `ExchangeOnlineManagement` (Compare-AdminAccess Exchange area, optional)
- Microsoft Edge for the PDF summary (optional; an HTML summary is kept otherwise)

Every script signs in with a browser window. None of them needs device code flow, so they work
in tenants that block it. Each script's help lists its roles and Graph scopes:

```powershell
Get-Help .\scripts\Compare-AdminAccess.ps1 -Full
```

## Usage

1. Create each break-glass account. Preview first:

   ```powershell
   $upn = 'bg01@somedomainsomewhere.onmicrosoft.com'
   .\scripts\New-BreakGlassAccount.ps1 -UserPrincipalName $upn -RoleAssignableGroup -WhatIf
   ```

   Run it again without `-WhatIf`, then use the Temporary Access Pass it prints to register two
   FIDO2 security keys at https://mysignins.microsoft.com/security-info.

2. Do the manual steps the script prints:
   - Owner at the Tenant Root Group, from a session with elevated access
   - Billing account owner on every billing account (the billing *account*, not a profile)
   - A Conditional Access policy that targets the emergency access group and requires the
     Phishing-resistant MFA authentication strength (Report-only first)

3. Compare with the original administrator:

   ```powershell
   $ref   = 'admin@somedomainsomewhere.com'
   $bg    = 'bg01@somedomainsomewhere.onmicrosoft.com',
            'bg02@somedomainsomewhere.onmicrosoft.com'
   $areas = 'EntraRoles', 'AzureRbac', 'Billing', 'Exchange', 'Ownership', 'Readiness'
   .\scripts\Compare-AdminAccess.ps1 -ReferenceUpn $ref -BreakGlassUpn $bg -Area $areas
   ```

   Fix every Missing and Warning item, and run it again until there are none.

4. Remove the Graph consent the work added, as the last step:

   ```powershell
   .\scripts\Remove-GraphConsentGrant.ps1 -IncludeAdminConsent -WhatIf
   .\scripts\Remove-GraphConsentGrant.ps1 -IncludeAdminConsent
   ```

## Negative tests

Prove the safety checks before you rely on them:

- `New-BreakGlassAccount.ps1 -UserPrincipalName bg01@somedomainsomewhere.com` must fail: break-glass
  accounts belong on the `.onmicrosoft.com` domain.
- `New-BreakGlassAccount.ps1` on an existing, complete account must change nothing.
- `Remove-GraphConsentGrant.ps1` without `-IncludeAdminConsent` must list a tenant-wide grant
  and keep it.
- After the Conditional Access policy is on, signing in to a break-glass account with anything
  other than its FIDO2 key must fail.

## What Compare-AdminAccess can't see

Azure PIM-eligible assignments, the pay-as-you-go Account administrator, Power Platform
environment roles, Purview role groups, and services outside the tenant (Azure DevOps, Partner
Center, Visual Studio subscriptions, your domain registrar). Check those by hand.

Its reports contain account names, object IDs, subscriptions, and billing account names. They
are ignored by git; keep them with your private records.

## License

[MIT](LICENSE)
