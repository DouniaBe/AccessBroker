# AccessBroker

## Overview

AccessBroker is a PowerShell-based infrastructure automation tool
for managing temporary SSH access to Linux servers using short-lived
SSH certificates.

The project reduces the risks and administrative overhead associated
with permanent SSH keys by combining centralized certificate issuance,
policy-based authorization and automated server deployment.

## Implemented functionality

- Protected runtime storage and structured logging.
- SSH Certificate Authority management.
- Policy-based SSH certificate issuance.
- Certificate registry and validity tracking.
- CSV-based server inventory validation.
- Real OpenSSH and simulated transport adapters.
- SSH host key verification using trusted known_hosts records.
- Linux platform detection and secure file transfer.
- Restricted non-interactive sudo validation.
- Automated SSH trust and principal configuration deployment.
- Configuration backup, validation and service reload.
- Certificate login and administrative connection verification.
- Automatic rollback when deployment validation fails.
- Bounded parallel deployment with configurable throttling.
- Per-target results and failure isolation.
- Controlled simulated failure injection.
- Centralized deployment logging with correlated identifiers.
- Deployment certificate cleanup from the SSH agent.
- Certificate expiration checks before real deployment workers start.
- Automated unit, integration and scale tests.

## Technologies

- PowerShell 7.4 or later
- OpenSSH
- SSH agent
- Bash
- Ubuntu Server 24.04 LTS
- AlmaLinux 9
- Pester
- PSScriptAnalyzer
- Git and GitHub

## Getting started

Import the module from the repository root:

```powershell
Import-Module './src/AccessBroker/AccessBroker.psd1' -Force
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

## Configuration

Example configuration files are available in the repository:

- [Example inventory](config/Inventory.example.csv)
- [Example policy](config/Policy.example.psd1)

The inventory contains the following fields:

| Field | Purpose |
|---|---|
| Host | Target server hostname or IP address |
| Port | SSH port |
| AdminUser | Authorized administrative SSH account |
| KeyPath | Administrative SSH private key path |
| Group | Server group defined in the access policy |

Operational inventories and policies must be adapted to the target
environment and stored outside the repository.

## Deployment

### Preview

Use `-WhatIf` to preview a deployment without issuing certificates
or modifying remote configuration.

```powershell
Invoke-ABDeployment `
    -InventoryPath $inventoryPath `
    -PolicyPath $policyPath `
    -TransportMode Real `
    -WhatIf
```

The variables must reference the intended local inventory and policy.

### Simulated deployment

Simulated execution does not contact real servers or issue
operational SSH certificates.

The following example creates an isolated inventory containing
two synthetic targets:

```powershell
$simulationPath = Join-Path `
    ([System.IO.Path]::GetTempPath()) `
    ('accessbroker-demo-' + [guid]::NewGuid().ToString('N'))

$null = New-Item `
    -ItemType Directory `
    -Path $simulationPath

$inventoryPath = Join-Path $simulationPath 'Inventory.csv'

1..2 | ForEach-Object {
    [pscustomobject]@{
        Host      = 'server-{0:00}.example.invalid' -f $_
        Port      = 22
        AdminUser = 'abadmin'
        KeyPath   = Join-Path $simulationPath 'synthetic-key'
        Group     = 'group-a'
    }
} | Export-Csv `
    -LiteralPath $inventoryPath `
    -NoTypeInformation

$params = @{
    InventoryPath = $inventoryPath
    PolicyPath    = './config/Policy.example.psd1'
    RuntimePath   = Join-Path $simulationPath 'runtime'
    TransportMode = 'Simulated'
    ThrottleLimit = 2
}

$results = Invoke-ABDeployment @params

$results | Select-Object Host, Status, Stage, DurationMs
```

To simulate a controlled deployment failure:

```powershell
$results = Invoke-ABDeployment @params `
    -SimulatedFailureHosts 'server-01.example.invalid'

$results | Select-Object Host, Status, Stage, RollbackStatus
```

Simulation artifacts are stored in the dedicated temporary directory
rather than the operational AccessBroker runtime.

### Real deployment prerequisites

- PowerShell and supported OpenSSH client utilities.
- A running SSH agent with support for certificate-related ssh-add
  operations, including `-C`.
- Authorized administrative SSH access.
- Independently verified SSH host keys.
- An existing trusted OpenSSH known_hosts file.
- An initialized AccessBroker Certificate Authority.
- Existing authorized Linux validation accounts.
- A valid policy and inventory.
- An authorized validation identity and corresponding private key.
- The restricted deployment helper installed on each target.
- Appropriate non-interactive sudo permissions.

Private keys and CA signing keys must remain protected.
Passphrases are entered interactively and are not stored by AccessBroker.

The known_hosts file must contain previously verified target
host keys in OpenSSH format. Its path can be supplied using
`-KnownHostsPath`.

### Server provisioning

The deployment helper is provided in
[remote/accessbroker-deploy](remote/accessbroker-deploy).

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
installation.

Do not grant unrestricted passwordless sudo.

Preserve administrative recovery access during provisioning.

On SELinux-enabled systems, restore the appropriate file contexts.

### Real deployment example

After completing the prerequisites, supply the operational paths
and authorized validation identity:

```powershell
$params = @{
    InventoryPath      = $inventoryPath
    PolicyPath         = $policyPath
    RuntimePath        = $runtimePath
    TransportMode      = 'Real'
    ValidationUserName = 'abtest'
    ValidationAccount  = 'abtest'
    ValidationKeyPath  = $validationKeyPath
    KnownHostsPath     = $knownHostsPath
    ThrottleLimit      = 2
}

Invoke-ABDeployment @params -WhatIf
```

Review the preview before executing the actual deployment:

```powershell
$results = Invoke-ABDeployment @params

$results | Select-Object `
    Host,
    Status,
    Stage,
    CertificateLoginSucceeded,
    RollbackStatus,
    DurationMs
```

The validation username and Linux account must match the
operational access policy.

### Deployment workflow

1. Validate policy and inventory.
2. Prepare authorized validation certificates.
3. Check certificate validity before real worker execution.
4. Establish an administrative recovery connection.
5. Transfer deployment data and create a configuration backup.
6. Apply and validate SSH configuration.
7. Reload the appropriate SSH service.
8. Verify certificate login and independent administrative access.
9. Complete deployment or attempt rollback.
10. Record the outcome and release deployment resources.

### Parallel execution

Parallel deployment is implemented using PowerShell runspaces.

`-ThrottleLimit` accepts values from 1 to 32 and defaults to 5.
A value of 1 provides sequential execution.

Certificate preparation and confirmation are coordinated before
workers start. Each worker imports the module and executes the
per-server deployment workflow independently.

Deployment results are returned in inventory order.

Simulated deployments additionally support:

| Parameter | Purpose |
|---|---|
| SimulatedPlatform | Selects Ubuntu or AlmaLinux |
| SimulatedDelayMilliseconds | Adds a controlled delay between 0 and 1000 milliseconds |
| SimulatedFailureHosts | Selects targets for controlled failure injection |

SimulatedDelayMilliseconds and SimulatedFailureHosts are rejected
in real mode. SimulatedPlatform is only used during simulation.

## Logging

AccessBroker records structured JSON Lines events in:

```text
<RuntimePath>/logs/accessbroker.jsonl
```

Deployment events include a shared run identifier and individual
per-target operation identifiers.

Deployment result logging is coordinated by the parent process.
The logging implementation also uses exclusive file access and
bounded retries to handle contention between independent writers.

Logs are intended for operational traceability and troubleshooting.
They are not tamper-proof audit storage.

## Project structure

| Directory | Purpose |
|---|---|
| src/ | PowerShell module and implementation |
| config/ | Example policies and server inventories |
| remote/ | Restricted Linux deployment helper |
| tests/Unit/ | Pester unit tests |
| tests/Integration/ | Integration, concurrency and scale tests |
| tests/Helpers/ | Shared test helpers |
| docs/ | Technical documentation and test evidence |

## Testing

Run the unit tests:

```powershell
Invoke-Pester -Path './tests/Unit' -Output Normal
```

Run the integration tests:

```powershell
Invoke-Pester -Path './tests/Integration' -Output Normal
```

Run the complete test suite:

```powershell
Invoke-Pester `
    -Path './tests/Unit', './tests/Integration' `
    -Output Normal
```

### Validation results

The local and real-environment validation completed on
26 December 2026 produced:

| Validation | Result |
|---|---|
| Complete Pester test suite | 1980/1980 passed |
| PowerShell syntax validation | 0 errors across 89 files |
| PSScriptAnalyzer | 0 findings |
| Real Ubuntu and AlmaLinux deployment | Passed |
| Real parallel deployment | Passed |
| Controlled rollback on both distributions | Passed |
| Certificate group isolation | Passed |
| Incorrect host key rejection | Passed |
| Expired certificate rejection | Passed |
| Deployment certificate cleanup | Passed |
| Concurrent logging integration | Passed |
| Managed file integrity verification | Passed |

Real integration checks were executed manually on Ubuntu Server
and AlmaLinux.

### Scale validation

Ten automated scale integration tests process 750 simulated
inventory records across multiple test scenarios.

- Target counts: 50 and 100.
- Throttle limits: 1, 5, 10 and 20.
- Successful deployment scenarios.
- Mixed failure and rollback scenarios.
- Result ordering and logging correlation.
- Bounded concurrency and failure isolation.

These tests validate deployment orchestration and simulated
scalability. They do not represent performance measurements
on 100 real servers.

See [Phase 9 integration and scale test evidence](docs/evidence/Phase9-Integration-Scale-Tests.md).
See [Real deployment test evidence](docs/evidence/Real-Deployment-Tests.md).

### Continuous integration

GitHub Actions automatically runs the complete Pester test
suite on Ubuntu 24.04 using Pester 6.3.0.

The first successful CI execution on 31 December 2026 returned
1980 passed tests, with no failures or skipped tests.

The workflow runs automatically on every push and can also
be triggered manually.

See the [GitHub Actions workflow](.github/workflows/pester.yml).

## Security considerations

- Never commit private keys, passphrases or real infrastructure details.
- Store operational configuration and logs outside the repository.
- Verify SSH host keys before establishing trust.
- Use explicitly authorized administrative access.
- Preserve existing administrative authentication.
- Verify actual certificate login rather than relying only on
  configuration validation.
- Preserve available recovery access when rollback fails.
- Remove deployment-owned agent certificates without removing
  unrelated identities.
- Avoid exposing raw transport diagnostics or credentials in logs.

## Current limitations

- Real deployment has been validated on Ubuntu Server 24.04
  and AlmaLinux 9.
- Only one deployment run per validation key should be active
  at a time.
- A certificate can expire after a deployment worker has started.
- Certificate expiration does not terminate existing SSH sessions.
- Removing a certificate from the SSH agent does not revoke it.
- Automatic certificate renewal, KRL-based revocation and CA
  rotation are outside the current MVP.
- An abrupt client termination may leave an unfinished server
  transaction requiring administrative recovery.
- Automated tests do not replace real integration validation.

## Documentation

- [Architecture](docs/Architecture.md) — system design, security
  controls, implementation decisions and operational lessons.
- [Operational Guidance](docs/Operational-Guidance.md) — initial
  server provisioning, operational limitations and manual recovery.
- [Integration and scale testing](docs/evidence/Phase9-Integration-Scale-Tests.md)
  — automated scalability and failure isolation evidence.
- [Real deployment testing](docs/evidence/Real-Deployment-Tests.md)
  — validation on Ubuntu and AlmaLinux.

## AI usage

ChatGPT and Claude were used to support technical research,
code suggestions, debugging, test development and documentation.
AI-assisted code was reviewed, adapted and combined with
manually written code.

## Project status

The approved MVP is functionally implemented and validated.

- Phase 7: secure server deployment and rollback validation.
- Phase 7.1: recovery handling improvements.
- Phase 8: bounded parallel deployment and centralized logging.
- Phase 9: integration, scalability and security validation.
- Phase 10: certificate lifecycle, error reporting, expiration
  checks and concurrent logging improvements.
- Continuous integration with GitHub Actions.
- Operational guidance and security risk analysis.

The core functionality and continuous integration workflow
have been implemented and validated.