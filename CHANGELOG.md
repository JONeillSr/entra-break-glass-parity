# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-04

### Added
- `scripts/New-BreakGlassAccount.ps1` v1.0.0: creates a cloud-only break-glass account with
  an unknown random password, adds it to the emergency access group, assigns permanent active
  Global Administrator, and issues a one-use Temporary Access Pass for FIDO2 registration.
- `scripts/Compare-AdminAccess.ps1` v1.0.6: read-only comparison of the original
  administrator with each break-glass account across Entra roles, Azure RBAC, billing,
  Exchange role groups, ownership, and sign-in readiness, with a CSV and color-coded PDF.
- `scripts/Remove-GraphConsentGrant.ps1` v1.0.0: removes the delegated consent grants
  Microsoft Graph PowerShell and Graph Explorer collect, including tenant-wide admin consent.
