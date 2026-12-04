# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-04

### Changed
- `scripts/Compare-AdminAccess.ps1` v1.0.7: the readiness check now covers password reset
  and password expiry. An account in scope of the user password reset policy but not
  registered for it is a Gap: turning off admin password reset doesn't take administrators
  out of that policy, and their sign-ins stop at a registration prompt they can't complete
  (error 50125). Admin password reset left on is a Warning. A password that can expire is a
  Gap when the domain sets an expiry, and a Warning otherwise. Requests the additional
  read-only scope `AuditLog.Read.All` for the password reset registration report.

## [1.0.0] - 2026-12-04

### Added
- `scripts/New-BreakGlassAccount.ps1` v1.0.1: creates a cloud-only break-glass account with
  an unknown random password, adds it to the emergency access group, assigns permanent active
  Global Administrator, and issues a one-use Temporary Access Pass for FIDO2 registration.
- `scripts/Compare-AdminAccess.ps1` v1.0.6: read-only comparison of the original
  administrator with each break-glass account across Entra roles, Azure RBAC, billing,
  Exchange role groups, ownership, and sign-in readiness, with a CSV and color-coded PDF.
- `scripts/Remove-GraphConsentGrant.ps1` v1.0.0: removes the delegated consent grants
  Microsoft Graph PowerShell and Graph Explorer collect, including tenant-wide admin consent.
