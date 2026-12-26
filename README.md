# AccessBroker

## Overview

AccessBroker is a PowerShell-based infrastructure automation tool
for managing temporary SSH access to Linux servers using short-lived
SSH certificates.

The project reduces the risks and administrative overhead associated
with permanent SSH keys.

## Implemented functionality

- Protected runtime storage and structured logging.
- SSH Certificate Authority management.
- Policy-based SSH certificate issuance.
- Certificate registry and validity tracking.
- CSV-based server inventory validation.
- Real OpenSSH and simulated transport adapters.
- Verified SSH host key registration.
- Linux platform detection and secure file transfer.
- Restricted non-interactive sudo validation.
- Automated SSH trust and principal configuration deployment.
- Configuration backup, validation and service reload.
- Certificate login and administrative connection verification.
- Automatic rollback when deployment validation fails.
- Per-target results and failure isolation.
- Deployment logging.
- Automated Pester tests.

## Remaining MVP functionality

- Parallel deployment with configurable throttling.
- Scale validation with 50 and 100 simulated servers.
- Final integrated reporting, documentation and validation.

## Technologies

- PowerShell 7.4 or later
- OpenSSH
- Bash for the restricted Linux deployment helper
- Ubuntu Server 24.04
- AlmaLinux 9
- Pester
- PSScriptAnalyzer
- Git and GitHub

## Getting started

Import the module from the repository root:

```powershell
Import-Module ./src/AccessBroker/AccessBroker.psd1 -Force
```

List available commands:

```powershell
Get-Command -Module AccessBroker
```

Consult command documentation:

```powershell
Get-Help Invoke-ABDeployment -Full
```

## Public commands

| Command | Purpose |
|---|---|
| New-ABCertificateAuthority | Initializes the SSH Certificate Authority |
| New-ABCertificate | Issues an authorized SSH certificate |
| Get-ABCertificate | Retrieves certificate registry records |
| Test-ABPolicy | Validates an access policy |
| Test-ABInventory | Validates server inventory records |
| Invoke-ABDeployment | Orchestrates secure server deployment |

## Deployment

Preview a deployment without issuing certificates or modifying
remote configuration:

```powershell
Invoke-ABDeployment `
    -InventoryPath './Inventory.csv' `
    -PolicyPath './Policy.psd1' `
    -WhatIf
```

Run a simulated deployment:

```powershell
$results = Invoke-ABDeployment `
    -InventoryPath './Inventory.simulated.csv' `
    -PolicyPath './Policy.psd1' `
    -TransportMode Simulated

$results | Group-Object Status
```

Simulated execution does not contact real servers or issue
operational certificates.

### Real deployment prerequisites

- Authorized administrative SSH access.
- Independently verified SSH host keys.
- An initialized AccessBroker Certificate Authority.
- Existing authorized Linux validation accounts.
- A valid policy and inventory stored outside the repository.
- An authorized validation identity and corresponding private key.
- The restricted deployment helper installed on each target.
- Appropriate non-interactive sudo permissions.

The helper is provided in `remote/accessbroker-deploy`.

An authorized administrator must install it as a root-owned
executable at `/usr/local/sbin/accessbroker-deploy`, with
permissions `0755`, after reviewing and backing up any existing
installation.

The required sudo permissions are restricted to the helper's
supported actions. Replace `OPERATOR` with the authorized
administrative account during server provisioning.

```text
OPERATOR ALL=(root) NOPASSWD: /usr/local/sbin/accessbroker-deploy validate
OPERATOR ALL=(root) NOPASSWD: /usr/local/sbin/accessbroker-deploy ^(prepare|apply|rollback|complete) [a-f0-9]{32}$
```

These rules require sudo support for regular-expression argument
matching. Validate sudoers configuration using `visudo` before
installation. Do not grant unrestricted passwordless sudo.

Preserve administrative recovery access during provisioning.
On SELinux-enabled systems, restore the appropriate file contexts.

### Deployment workflow

1. Validate policy and inventory.
2. Prepare authorized validation certificates.
3. Establish an administrative recovery connection.
4. Transfer deployment data and create a backup.
5. Apply and validate SSH configuration.
6. Reload the appropriate SSH service.
7. Verify certificate login and independent administrative access.
8. Complete deployment or attempt rollback.
9. Record the outcome and release resources.

The current implementation processes validated targets in parallel using PowerShell 7.
Parallel deployment is controlled by `-ThrottleLimit`, which accepts
values from 1 to 32 and defaults to 5. A value of 1 provides sequential
execution.

Certificate preparation and confirmation are coordinated before workers
start. Each worker imports the module and executes the per-server
deployment workflow independently.

Simulated deployments support `-SimulatedDelayMilliseconds` (0-1000)
and `-SimulatedFailureHosts` for controlled performance and error tests.
These options are not permitted in real mode.

Deployment results are returned in inventory order. Operational logging
is coordinated by the parent process, with a shared run identifier and
individual per-target operation identifiers.

## Project structure

| Directory | Purpose |
|---|---|
| src/ | PowerShell module and implementation |
| config/ | Example policies and server inventories |
| remote/ | Restricted Linux deployment helper |
| tests/Unit/ | Pester unit tests |
| tests/Helpers/ | Shared test helpers |
| docs/ | Technical documentation |

## Testing

Run all unit tests:

```powershell
Invoke-Pester -Path ./tests/Unit -Output Normal
```

Phase 7 validation:

- 1,946 passing Pester unit tests across 41 test files.
- Successful real deployment on Ubuntu Server and AlmaLinux.
- Successful controlled rollback tests on Ubuntu Server and AlmaLinux.
- Successful public deployment of both servers using a CSV inventory.
- Successful certificate login and group access isolation checks.
- Successful deployment result logging.

Real integration checks were executed manually.
Simulated deployments with 50 and 100 targets have been validated.

## Security considerations

- Never commit private keys, passphrases or real infrastructure details.
- Store operational configuration and logs outside the repository.
- Verify SSH host keys before establishing trust.
- Use explicitly authorized administrative access.
- Preserve existing administrative authentication.
- Verify certificate login rather than relying only on SSH exit codes.
- Preserve available recovery access when rollback fails.
- Certificate expiration does not terminate existing SSH sessions.
- Mocked tests do not replace real integration validation.

## Documentation

See [Architecture](docs/Architecture.md) for the system design,
security controls and implementation decisions.

## Project status

Phase 7: secure sequential deployment implemented and validated.

Phase 7.1: recovery handling after failed preparation corrected and
validated on both supported Linux distributions.

Phase 8: bounded parallel deployment, simulated failure injection and
centralized logging implemented and validated.

Validation completed:
- 1,960 passing Pester tests.
- Six-target simulated concurrency test with throttle limits 1 and 3.
- Successful public parallel deployment on Ubuntu and AlmaLinux.
- Controlled parallel recovery tests using the real private deployment
  worker on both distributions.
- Administrative access, certificate group isolation and managed file
  integrity verified after recovery.

Phase 9: integration and scale validation completed.

- Ten passing integration tests covering 750 simulated inventory records.
- Throttle limits 1, 5, 10 and 20 verified.
- Mixed failures and rollback isolation verified.
- Incorrect host keys and expired certificates rejected on both real targets.

See [Phase 9 test evidence](docs/evidence/Phase9-Integration-Scale-Tests.md).

Next phase: final MVP quality review.

The approved MVP remains unchanged.