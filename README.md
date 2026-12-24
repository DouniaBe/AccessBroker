# AccessBroker

## Overview

AccessBroker is a PowerShell module designed to automate temporary
SSH access to Linux servers using short-lived OpenSSH certificates.

The project reduces the administrative overhead and security risks
associated with managing permanent SSH keys across multiple servers.

AccessBroker uses a central SSH Certificate Authority, policy-based
authorization, a certificate registry and a CSV-based server inventory.

## Implementation status

The following components have been implemented:

- Protected runtime storage.
- SSH Certificate Authority management.
- Access policy validation.
- Policy-based SSH certificate issuance.
- Certificate registration and status tracking.
- CSV-based server inventory validation.
- Native process execution.
- Real OpenSSH and simulated transport adapters.
- Verified SSH host key registration.
- Linux platform detection.
- Secure SCP file transfer.
- Non-interactive sudo permission validation.
- Pester unit tests.

The following MVP components remain under development:

- Automated SSH trust and principal configuration rollout.
- Remote configuration backup, validation and recovery.
- SSH service reload and certificate-based login verification.
- Parallel deployment with configurable throttling.
- Complete deployment logging and reporting.
- Large-scale deployment validation.

## Technologies

- PowerShell 7.4 or later
- OpenSSH
- Ubuntu Server 24.04
- AlmaLinux 9
- Pester
- PSScriptAnalyzer
- Git and GitHub

## Getting started

Import the module from the repository root:

    Import-Module ./src/AccessBroker/AccessBroker.psd1 -Force

List the available public commands:

    Get-Command -Module AccessBroker

Consult the help for an implemented command:

    Get-Help New-ABCertificate -Full

## Current public commands

| Command | Purpose |
|---|---|
| New-ABCertificateAuthority | Initializes the SSH Certificate Authority |
| New-ABCertificate | Issues an authorized SSH certificate |
| Get-ABCertificate | Retrieves certificate registry records |
| Test-ABPolicy | Validates an access policy |
| Test-ABInventory | Validates a server inventory |

## Project structure

| Directory | Purpose |
|---|---|
| src/ | PowerShell module and implementation |
| config/ | Example policies and server inventories |
| tests/Unit/ | Pester unit tests |
| tests/Helpers/ | Shared test helper functions |
| tests/Integration/ | Integration test directory |
| docs/ | Technical documentation |
| examples/ | Usage examples |
| evidence/ | Sanitized testing and validation evidence |

## Testing

Run the unit tests from the repository root:

    Invoke-Pester -Path ./tests/Unit -Output Normal

The Phase 6 baseline contains 1,869 passing Pester unit tests.

Real SSH transport and preflight checks have also been performed
on Ubuntu Server and AlmaLinux.

Successful preflight tests do not imply that the complete automated
deployment workflow has been implemented or validated.

## Security considerations

- Private keys and passphrases must never be committed.
- Real infrastructure details must remain outside the repository.
- SSH host keys must be verified before trust is established.
- Remote operations require explicitly authorized administrative access.
- Temporary certificate validity does not terminate existing SSH sessions.
- Mocked transport tests do not replace real integration validation.

## Documentation

See [Architecture](docs/Architecture.md) for the system design,
security controls, implementation decisions and planned workflows.

## Project status

Under active development as an Automation and Scripting project.

The approved MVP remains unchanged.