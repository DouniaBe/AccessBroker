# AccessBroker – Architecture

- **Version:** 1.0
- **Status:** Functional MVP implemented and validated
- **Last updated:** 31 December 2026

This document describes the implemented AccessBroker architecture,
its design decisions, security controls, validation results and
remaining limitations.

The approved MVP scope remains unchanged.

## 1. Purpose and scope

AccessBroker is a PowerShell module for managing temporary SSH
access across multiple Linux servers.

A trusted administrator receives user public keys and issues
short-lived SSH certificates according to an access policy.

The module automates two related processes:

1. Policy-based SSH certificate issuance.
2. Secure deployment of certificate trust and principal authorization
   across multiple Linux servers.

| MVP area | Implemented capability |
|---|---|
| Certificate management | Protected local CA and authorized certificate issuance |
| Policy | User, public key, principal, group and validity authorization |
| Registry | Persistent certificate records and validity tracking |
| Deployment | CSV-based automated deployment and authentication validation |
| Safety | Configuration backup, validation and recovery |
| Scale | Bounded parallel execution and failure isolation |
| Transport | Real OpenSSH and simulated transport |
| Traceability | Structured logging and per-target results |
| Testing | Pester, real Linux integration and simulated scale validation |

AccessBroker runs on a trusted administrative workstation.
Real deployments have been validated from macOS against Ubuntu
Server 24.04 and AlmaLinux 9.

The Linux targets do not require PowerShell.

A GUI, public self-service portal, online CA service, Linux account
provisioning and automatic removal of permanent administrative keys
are outside the mandatory scope.

## 2. System architecture

### 2.1 Components and dependencies

```mermaid
flowchart TD
    Admin[Trusted Administrator] --> API[Public PowerShell Commands]

    API --> CM[Certificate Manager]
    API --> OR[Deployment Orchestrator]
    API --> REG[Certificate Registry]

    Key[User Public Key] --> CM
    PSD[Policy PSD1] --> PO[Policy Engine]
    CSV[Inventory CSV] --> IN[Inventory Manager]

    CM --> PO
    CM --> CA[Protected Local SSH CA]
    CM --> REG
    REG --> JSON[Registry JSON]

    OR --> PO
    OR --> IN
    OR --> CM
    OR --> AG[SSH Agent Adapter]

    OR --> WP[Bounded Parallel Workers]
    WP --> DE[Per-Server Deployment]
    DE --> TR[Transport Contract]

    TR --> RT[Real OpenSSH Transport]
    TR --> ST[Simulated Transport]

    RT --> U[Ubuntu]
    RT --> A[AlmaLinux]
    ST --> SIM[Controlled Server Responses]

    DE --> RES[Structured Deployment Results]
    RES --> OR

    CM --> LOG[Structured Logging]
    OR --> LOG
    LOG --> JSONL[JSON Lines Log]
```

### 2.2 Component responsibilities

| Component | Responsibility |
|---|---|
| Certificate Manager | CA initialization, signing and certificate metadata validation |
| Policy Engine | Policy validation and authorization of certificate requests |
| Inventory Manager | CSV validation and target classification |
| Certificate Registry | Serial allocation, persistence and validity tracking |
| Deployment Orchestrator | Preparation, worker coordination and result aggregation |
| SSH Agent Adapter | Inspection, loading and removal of deployment certificates |
| Per-Server Deployment | Configuration, validation, authentication and recovery |
| Transport | Real or simulated execution of deployment operations |
| Logging | Persistence of sanitized operational events |

PowerShell coordinates operations while OpenSSH provides certificate
signing and SSH communication.

The CA private key remains within the trusted administrative
environment.

## 3. Module structure

### 3.1 Repository layout

The repository uses separate public and private PowerShell functions.

```text
AccessBroker/
├── src/AccessBroker/
│   ├── AccessBroker.psd1
│   ├── AccessBroker.psm1
│   ├── Public/
│   │   ├── New-ABCertificateAuthority.ps1
│   │   ├── New-ABCertificate.ps1
│   │   ├── Get-ABCertificate.ps1
│   │   ├── Test-ABPolicy.ps1
│   │   ├── Test-ABInventory.ps1
│   │   └── Invoke-ABDeployment.ps1
│   └── Private/
│       ├── Invoke-ABDeploymentAgent.ps1
│       ├── Invoke-ABServerDeployment.ps1
│       ├── Invoke-ABTransport.ps1
│       ├── Invoke-ABFakeTransport.ps1
│       ├── Write-ABLogEvent.ps1
│       └── Other internal functions
├── config/
│   ├── Policy.example.psd1
│   └── Inventory.example.csv
├── remote/
│   └── accessbroker-deploy
├── tests/
│   ├── Unit/
│   ├── Integration/
│   └── Helpers/
├── docs/
│   ├── Architecture.md
│   └── evidence/
├── .gitignore
└── README.md
```

The manifest declares module metadata, PowerShell requirements
and exported commands.

The root module loads public and private functions. Public commands
provide the external interface, while private functions implement
internal behavior.

### 3.2 Selected implemented internal functions

| Function | Responsibility |
|---|---|
| Initialize-ABRuntime | Initializes and validates protected runtime storage |
| Get-ABRuntimePaths | Resolves runtime paths |
| Import-ABPolicy | Loads and validates policy data |
| Get-ABPublicKeyFingerprint | Calculates a public key fingerprint |
| Invoke-ABCertificateSigning | Performs certificate signing |
| Import-ABCertificateRegistry | Loads certificate registry data |
| Register-ABCertificate | Persists a certificate record |
| Invoke-ABServerDeployment | Executes one target deployment |
| Invoke-ABDeploymentAgent | Wraps SSH agent operations |
| Invoke-ABTransport | Provides the shared transport interface |
| Invoke-ABFakeTransport | Provides controlled simulated responses |
| Get-ABServerPlatform | Determines the target Linux platform |
| Test-ABSudoAccess | Validates required administrative permissions |
| Write-ABLogEvent | Persists structured log events |

The table is not an exhaustive list of private functions.

### 3.3 Runtime storage

Operational data is stored outside the repository, by default
under `~/.accessbroker/`.

```text
~/.accessbroker/
├── ca/
│   ├── ca_key
│   └── ca_key.pub
├── certificates/
├── registry/
│   └── certificates.json
├── logs/
│   └── accessbroker.jsonl
├── config/
└── ssh/
    └── known_hosts
```

The runtime path is configurable.

Administrative and validation private keys remain separately
controlled by the administrator. User private keys are never
collected during certificate issuance.

Only synthetic configuration and sanitized evidence belong in
the repository.

## 4. Interfaces and data structures

### 4.1 Public interface

The module exports six commands.

| Command | Responsibility |
|---|---|
| New-ABCertificateAuthority | Initializes the local certificate authority |
| New-ABCertificate | Issues an authorized certificate |
| Get-ABCertificate | Retrieves certificate records |
| Test-ABPolicy | Validates the access policy |
| Test-ABInventory | Validates inventory records |
| Invoke-ABDeployment | Coordinates server deployment |

The implemented parameter contracts are available through:

```powershell
Get-Command -Module AccessBroker

Get-Help Invoke-ABDeployment -Full
```

Mutating commands support `ShouldProcess` where applicable.

Deployment preview using `-WhatIf` returns skipped results without
issuing certificates or changing remote configuration.

Global validation errors stop execution. Individual target errors
are represented in structured deployment results.

### 4.2 Deployment parameters

| Parameter | Purpose |
|---|---|
| InventoryPath | CSV target inventory |
| PolicyPath | Access policy |
| RuntimePath | AccessBroker runtime location |
| TransportMode | Real or Simulated |
| ValidationUserName | Policy identity used for certificate validation |
| ValidationAccount | Existing Linux validation account |
| ValidationKeyPath | Validation private key path |
| KnownHostsPath | Previously verified OpenSSH host keys |
| SimulatedPlatform | Ubuntu or AlmaLinux simulation |
| ThrottleLimit | Maximum concurrent deployment workers |
| SimulatedDelayMilliseconds | Controlled simulated delay |
| SimulatedFailureHosts | Controlled simulated apply failures |
| TimeoutSeconds | Individual transport operation timeout |
| ConnectTimeoutSeconds | SSH connection timeout |

InventoryPath and PolicyPath are mandatory.

Real deployment requires an authorized validation identity,
its corresponding private key and the appropriate local prerequisites.

Implemented defaults:

- TransportMode: Real.
- ThrottleLimit: 5.
- TimeoutSeconds: 30.
- ConnectTimeoutSeconds: 10.

ThrottleLimit accepts values from 1 to 32.

Timeouts apply to individual transport operations, not the
entire deployment transaction.

### 4.3 Access policy

The policy uses the PowerShell data file format, PSD1.

Policy data is loaded without executing it as a PowerShell script.

The schema contains:

- SchemaVersion.
- Users and authorized public key fingerprints.
- Authorized group and principal combinations.
- Maximum certificate validity.
- Server groups and associated Linux accounts.
- Authorized principals for those accounts.

See [Policy.example.psd1](../config/Policy.example.psd1)
for the repository example.

Before certificate issuance, the module verifies:

1. The requested user exists.
2. The supplied public key matches an authorized fingerprint.
3. The requested group and principal are authorized.
4. The requested validity satisfies the applicable policy.
5. The corresponding server group and principal mapping are valid.

A policy rejection must not be bypassed to create a validation
certificate.

### 4.4 Server inventory

The inventory uses CSV.

```csv
Host,Port,AdminUser,KeyPath,Group
ubuntu.example.invalid,22,admin,/example/keys/admin_key,group-a
alma.example.invalid,22,admin,/example/keys/admin_key,group-b
```

| Field | Meaning |
|---|---|
| Host | Hostname or IP address |
| Port | SSH port |
| AdminUser | Existing administrative SSH account |
| KeyPath | Local administrative private key path |
| Group | Server group defined by the access policy |

Global inventory errors prevent deployment.

Invalid individual records receive explicit failure results
while unrelated valid records remain eligible for execution.

Real-mode validation checks local identity paths. Remote
preflight checks connectivity, host identity, platform and
required administrative privileges.

Simulation does not require real private keys or reachable servers.

### 4.5 Certificate registry

The JSON registry stores certificate metadata and persistent
serial allocation state.

Certificate records include:

- Serial.
- UserName.
- PublicKeyFingerprint.
- Principal.
- Group.
- ValidFromUtc.
- ValidToUtc.
- IssuedAtUtc.
- CertificatePath.

Serial numbers are reserved before signing and are not reused
after a failed issuance.

Registry updates are coordinated to protect persistent state.

An existing CA with missing or inconsistent registry state
must not silently restart certificate serial allocation.

Certificate status is derived from validity timestamps.

An active registry record does not guarantee that a target
server trusts or authorizes the certificate.

Removing a loaded certificate from the SSH agent does not
remove its registry record or revoke the certificate.

### 4.6 Deployment results

The deployment interface returns structured PowerShell objects.

| Category | Fields |
|---|---|
| Identification | RunId, OperationId, RecordNumber, Host, Port, Group |
| Execution | TransportMode, Status, Stage |
| Configuration | BackupCreated, ConfigurationValidated, ReloadSucceeded |
| Authentication | CertificateLoginSucceeded, AdminConnectionVerified |
| Recovery | RollbackStatus, RecoveryConnectionClosed, RecoveryControlPath |
| Operational feedback | CleanupSucceeded, LogSucceeded, ErrorMessage |
| Timing | StartedAtUtc, FinishedAtUtc, DurationMs |

Deployment check fields distinguish successful operations,
failed operations and operations that were not attempted.

| Status | Meaning |
|---|---|
| Succeeded | Required deployment and authentication checks passed |
| Failed | Execution failed without a verified rollback being required |
| RolledBack | Deployment failed and restoration was verified |
| RollbackFailed | Required recovery failed or could not be verified |
| Skipped | Execution was intentionally prevented |

A successful rollback is not classified as a successful deployment.

### 4.7 Logging contract

Logging uses JSON Lines, with one JSON object per line.

Example:

```json
{
  "TimestampUtc": "2026-12-26T10:00:00Z",
  "OperationId": "example-001",
  "Level": "Information",
  "Component": "Certificate",
  "Event": "CertificateIssued",
  "Host": null,
  "Serial": 1001,
  "TransportMode": null,
  "Message": "Certificate issued successfully."
}
```

The example is formatted for readability. Actual JSONL records are
written as single lines.

Deployment logging correlates events through a shared RunId
and individual result operation identifiers.

Raw transport diagnostics, private keys and passphrases must
not be persisted in operational logs.

## 5. Core workflows

### 5.1 CA initialization and certificate issuance

CA initialization creates protected runtime storage and a
passphrase-protected SSH certificate authority.

Existing or inconsistent key material must not be overwritten.

Certificate issuance validates authorization, reserves a serial,
uses OpenSSH to sign the public key and verifies the resulting
certificate metadata.

```mermaid
flowchart TD
    A[Certificate Request] --> B[Validate Policy and Public Key]
    B --> C{Authorized?}

    C -->|No| X[Reject Request]
    C -->|Yes| D{Execution Approved?}

    D -->|No| Y[Preview or Skip]
    D -->|Yes| E[Verify CA and Reserve Serial]

    E --> F[Sign Public Key]
    F --> G[Inspect Certificate Metadata]
    G --> H{Certificate Valid?}

    H -->|No| Z[Report Issuance Failure]
    H -->|Yes| I[Persist Registry Record]

    I --> J{Registration Successful?}
    J -->|No| Z
    J -->|Yes| K[Return Certificate Record]
```

Interactive passphrase entry was used during real integration
validation.

Passphrases are not stored by the module.

A failed signing attempt consumes its reserved serial number.
A certificate must not be reported as successfully issued before
its required validation and registration succeed.

### 5.2 Deployment preparation

The public deployment orchestrator performs the following
operations before starting workers:

1. Load and validate policy and inventory.
2. Resolve target records and local prerequisites.
3. Evaluate preview and confirmation.
4. Resolve group-specific validation contexts.
5. Issue authorized validation certificates for real deployment.
6. Validate the returned certificate metadata and path.
7. Make the required certificates available in the SSH agent.
8. Construct independent per-target worker parameters.

The certificate record is obtained directly from
`New-ABCertificate`.

The deployment no longer identifies newly issued certificates
by comparing registry snapshots before and after signing.

This avoids ambiguity caused by unrelated concurrent issuance.

If preparation fails for a particular group, the targets
depending on that group receive controlled failure results.
Successfully prepared groups may continue independently.

### 5.3 SSH agent lifecycle

The private `Invoke-ABDeploymentAgent` function provides a
mockable interface to SSH agent operations.

The orchestrator distinguishes between:

- Identities already present in the SSH agent.
- Certificates added by the current deployment.

```mermaid
flowchart TD
    A[Inspect Agent Identities] --> B{Certificate Already Loaded?}

    B -->|Yes| C[Preserve Existing Certificate]
    B -->|No| D[Create Temporary Companion File]

    D --> E[Track Deployment-owned Certificate]
    E --> F[Load and Verify Certificate]
    F --> G[Remove Temporary Companion File]

    C --> H[Execute Deployment Workers]
    G --> H

    H --> I[Finally Cleanup]
    I --> J[Remove Deployment-owned Certificates]
    J --> K[Verify Removal]
```

Existing identities must not be removed by deployment cleanup.

Temporary companion certificate files are not allowed to
overwrite pre-existing files.

Only one deployment run per validation key should be active
at a time because the companion certificate path is derived
from that validation key.

Cleanup is performed during normal execution and handled
failure paths. Abrupt process termination may prevent
finally blocks from executing.

### 5.4 Certificate expiration

Real deployment workers receive the certificate expiration
timestamp as a DateTimeOffset value.

Before contacting the server, a worker checks whether the
certificate is already expired.

Expired certificates produce a failed deployment result
with stage `CertificateValidity`.

No rollback is required when the worker rejects the certificate
before contacting the server.

This check does not guarantee that a certificate remains valid
throughout an entire deployment.

If expiration causes authentication to fail after configuration
changes, the existing recovery workflow handles that failure.

### 5.5 Safe per-server deployment

| Stage | Responsibility |
|---|---|
| PlatformValidation | Detect and validate the target platform |
| SudoValidation | Verify required restricted privileges |
| RecoveryConnection | Establish and verify recovery access |
| FileTransfer | Transfer required deployment artifacts |
| PrepareDeployment | Prepare the transaction and configuration backup |
| ApplyDeployment | Apply, validate and reload SSH configuration |
| CertificateLogin | Test authentication with the intended certificate |
| AdminConnection | Verify independent administrative access |
| CompleteDeployment | Complete the server transaction |
| Complete | Return the successful deployment result |

The Linux helper is implemented in
`remote/accessbroker-deploy`.

It manages the deployment transaction and its associated
configuration operations through restricted actions.

Managed configuration includes:

- `/etc/ssh/accessbroker/ca.pub`
- Account-specific principal files under
  `/etc/ssh/accessbroker/principals/`
- `/etc/ssh/sshd_config.d/60-accessbroker.conf`

The helper validates SSH configuration before reloading
the appropriate SSH service.

Existing administrative authentication is preserved.

### 5.6 Recovery behavior

```mermaid
flowchart TD
    A[Validate Prerequisites] --> B{Ready?}
    B -->|No| F[Failed]
    B -->|Yes| C[Preserve Recovery Connection]

    C --> D[Prepare Configuration Backup]
    D --> E[Apply Validate and Reload]

    E --> G{Configuration Successful?}
    G -->|No| R[Attempt Recovery]
    G -->|Yes| H[Test Certificate Login]

    H --> I{Certificate Accepted?}
    I -->|No| R
    I -->|Yes| J[Verify Administrative Access]

    J --> K{Admin Access Available?}
    K -->|No| R
    K -->|Yes| L[Complete Deployment]

    R --> M{Recovery Verified?}
    M -->|Yes| N[RolledBack]
    M -->|No| O[RollbackFailed]

    L --> P[Succeeded]
```

Rollback is a safety mechanism within the deployment workflow.

Recovery attempts restore affected configuration and metadata,
validate the restored configuration, reload where necessary
and verify administrative access.

A failed preparation without an active transaction and without
configuration changes does not require rollback.

If recovery cannot be verified, the result must report the
failure and preserve available recovery access.

A hard client interruption can leave an unfinished transaction.
This requires an administrative recovery procedure and is
not covered by guaranteed automatic crash recovery.

### 5.7 Transport abstraction

Both transport modes share the same deployment orchestration.

| Mode | Behavior |
|---|---|
| Real | Uses OpenSSH and the restricted Linux deployment helper |
| Simulated | Returns controlled responses without contacting real servers |

The real transport handles process output, exit codes,
timeouts and trusted host verification.

The simulated transport supports controlled delays and
failure injection for repeatable testing.

Simulation does not issue operational certificates or modify
real server configuration.

### 5.8 Parallel execution

```mermaid
flowchart TD
    A[Validated Targets and Group Contexts] --> B[ForEach-Object -Parallel]

    T[ThrottleLimit] --> B

    B --> W1[Worker 1]
    B --> W2[Worker 2]
    B --> WN[Worker N]

    W1 --> D1[Per-Server Deployment]
    W2 --> D2[Per-Server Deployment]
    WN --> DN[Per-Server Deployment]

    D1 --> C[Transport Contract]
    D2 --> C
    DN --> C

    C --> R[Real OpenSSH]
    C --> S[Simulated Transport]

    R --> O[Structured Results]
    S --> O

    O --> P[Parent Result Aggregation]
    P --> L[Centralized Deployment Logging]
```

The orchestrator uses PowerShell 7
`ForEach-Object -Parallel`.

Each parallel worker imports the module and receives an
independent target context.

Certificate preparation and registry updates occur before
worker execution.

Workers return structured results rather than independently
coordinating deployment result logs.

The parent aggregates results and returns them in inventory
order.

ThrottleLimit bounds concurrent execution but does not
guarantee that its maximum is reached under every workload.

A failure affecting one target must not unnecessarily
prevent unrelated targets from completing.

### 5.9 Concurrent logging

Deployment logging is coordinated by the parent process.

Independent AccessBroker processes may nevertheless write
to the same runtime log.

The logging implementation addresses this through:

- Validation of the log file and its filesystem permissions.
- Exclusive file access during persistence.
- Bounded retries when opening the log file fails because
  of temporary contention.
- Appending one complete UTF-8 JSON Lines record.
- Releasing file handles after persistence.

The implementation does not claim tamper-proof storage or
protection against every possible external filesystem change.

The concurrent logging integration test validates two
independent writers using a previously initialized runtime
and an initially absent log file.

## 6. Security architecture

### 6.1 Trust model

```mermaid
flowchart TD
    subgraph AdminEnvironment[Trusted Administrative Environment]
        Admin[Administrator] --> AB[AccessBroker]
        Policy[Access Policy] --> AB
        AB --> CA[Protected CA Private Key]
        AB --> REG[Registry and Logs]
    end

    subgraph UserEnvironment[User Environment]
        PUB[User Public Key]
        PRIV[User Private Key]
        CERT[Signed SSH Certificate]
        CLIENT[SSH Client]

        PRIV -->|Local Signature| CLIENT
        CERT --> CLIENT
    end

    subgraph ServerEnvironment[Target Linux Server]
        TRUST[Trusted CA Public Key]
        PRINC[Authorized Principals]
        AUTH[OpenSSH Authentication]

        TRUST --> AUTH
        PRINC --> AUTH
    end

    PUB --> AB
    AB --> CERT
    AB -->|Deploy CA Public Key| TRUST
    AB -->|Deploy Authorized Principals| PRINC
    CLIENT -->|Certificate and Signature| AUTH
```

The administrator controls certificate issuance and policy.

The user's private key remains under the user's control.

Target servers receive the CA public key rather than the
CA private key.

### 6.2 Group authorization

AccessBroker combines policy-based certificate issuance
with server-side principal configuration.

OpenSSH certificates do not contain a dedicated AccessBroker
server-group authorization field.

Group restrictions therefore depend on the assigned principals
and the principal configuration of each target account.

For example:

| Certificate principal | Group A allows team-a | Group B allows team-b |
|---|---|---|
| team-a | Accepted | Rejected |
| team-b | Rejected | Accepted |

This isolation has been validated using real Ubuntu and
AlmaLinux targets.

### 6.3 Security controls and residual risks

| Risk | Implemented control or limitation |
|---|---|
| CA compromise | Passphrase protection and restricted local storage |
| Unauthorized issuance | Policy validation and public key fingerprint matching |
| Server impersonation | Independently verified known_hosts records and SSH host verification |
| Excessive privileges | Restricted non-interactive sudo operations |
| Administrative lockout | Backup, configuration validation, authentication checks and recovery |
| Agent identity accumulation | Deployment-owned certificate cleanup |
| Expired certificate | Validity tracking and pre-worker expiration checks |
| Concurrent logging conflicts | Exclusive file access and bounded retries |
| Secret exposure | Protected runtime storage and sanitized logging |
| Client interruption | Recovery artifacts and administrative intervention when required |

The administrator must verify host identity before establishing
trust. Host fingerprint registration is not exposed as a
public AccessBroker command.

Certificate expiration does not terminate existing SSH sessions.

Immediate revocation and automatic certificate renewal remain
outside the current MVP.

## 7. Design decisions

The architecture follows the design choices established
during the approved project proposal.

| Decision | Alternatives considered | Rationale and trade-off |
|---|---|---|
| PowerShell module | Separate scripts | Reusability, structured commands and clear function boundaries |
| Native OpenSSH | Posh-SSH, PowerShell Remoting over SSH, Ansible | Native certificate tooling without target-side PowerShell; requires explicit process handling |
| SSH certificate signing | Custom cryptographic implementation | Reuses established OpenSSH certificate functionality |
| Local CA | Vault, step-ca, Teleport | Avoids an additional online access platform; local CA protection becomes critical |
| PSD1, CSV and JSON | External database | Simple configuration and persistence; file validation and coordinated writes are required |
| Shared transport abstraction | Separate real and simulated deployment implementations | Reuses orchestration and enables controlled testing |
| ForEach-Object -Parallel | Sequential execution, jobs, custom runspaces | Native bounded concurrency with independent worker initialization |
| Controlled deployment | Direct configuration edits | Adds validation and recovery before declaring success |
| Private SSH agent adapter | Direct native calls throughout the orchestrator | Centralizes agent operations and improves testability |
| Centralized logging | Independent worker result logging | Simplifies event correlation and reduces concurrent writes |

These choices support the project scope without introducing
additional infrastructure services.

### 7.1 Technical references

The following references are retained from the project proposal
as technical research and design references.

- [OpenSSH ssh-keygen manual](https://man.openbsd.org/ssh-keygen)
- [OpenSSH sshd_config manual](https://man.openbsd.org/sshd_config)
- [Posh-SSH repository](https://github.com/darkoperator/Posh-SSH)
- [Vault SSH signed certificates](https://developer.hashicorp.com/vault/docs/secrets/ssh/signed-ssh-certificates)
- [Smallstep step-ca documentation](https://smallstep.com/docs/step-ca/)
- [Teleport authentication architecture](https://goteleport.com/docs/reference/architecture/authentication/)
- [PowerShell remoting over SSH](https://learn.microsoft.com/en-us/powershell/scripting/learn/remoting/ssh-remoting-in-powershell-core?view=powershell-7)
- [Ansible documentation](https://docs.ansible.com/ansible/latest/)
### 7.2 Operational lessons learned and risk analysis

Real deployment validation on Ubuntu and AlmaLinux demonstrated
that secure SSH automation requires more than generating certificates
and transferring configuration files.

#### SELinux and platform differences

The supported Linux distributions use the same OpenSSH certificate
mechanism but differ in service management and security policies.

Ubuntu uses `ssh.service`, while AlmaLinux uses `sshd.service`.
During AlmaLinux validation, SELinux remained in enforcing mode.

Linux ownership and file permissions alone do not guarantee that
a service can access its configuration. On SELinux-enabled systems,
the relevant security contexts must also be correct.

AccessBroker accounts for these differences through platform
detection and distribution-aware deployment operations. Appropriate
SELinux file contexts are restored where required.

Disabling SELinux to make deployment succeed would weaken the
security of the target system and is not an acceptable solution.

#### Privilege separation and sudo

Deploying SSH trust configuration requires elevated privileges.
However, granting unrestricted passwordless sudo would expose the
target server to unnecessary administrative risk.

AccessBroker therefore separates unprivileged orchestration from
privileged server operations through a restricted, root-owned
deployment helper.

Non-interactive sudo permissions are limited to supported helper
actions and validated transaction identifiers.

The deployment prerequisite checks verify the required access
profile and reject unexpected passwordless operations. These checks
are not intended to audit every effective administrator privilege.

This design reduces the privileges required by the automation
process while retaining administrative control over initial
server provisioning.

#### Administrative lockout and recovery

Changing SSH authentication configuration remotely introduces
the risk of losing administrative access to the target server.

A successful SSH configuration syntax check does not guarantee
that certificate authentication or subsequent administrative
connections will succeed.

The deployment workflow therefore combines:

- A verified administrative recovery connection.
- Backups of affected configuration.
- SSH configuration validation before service reload.
- Certificate authentication verification.
- Independent administrative authentication verification.
- Rollback attempts when deployment validation fails.

Real deployment and controlled recovery tests demonstrated
the importance of validating both configuration correctness
and actual authentication behavior.

Rollback reduces the risk of administrative lockout but cannot
guarantee recovery under every infrastructure failure or abrupt
client interruption. Independent administrative recovery access
remains necessary.

#### Residual risk assessment

| Risk | Mitigation | Remaining limitation |
|---|---|---|
| Incorrect SELinux contexts | Platform-aware context restoration | Custom security policies may require administrative review |
| Excessive sudo privileges | Restricted helper actions and prerequisite validation | Initial sudo configuration must be trusted |
| Administrative lockout | Backup, validation, recovery connection and rollback | Independent recovery access may still be required |
| Client interruption | Recovery artifacts and transaction management | Automatic crash recovery is not guaranteed |
| Concurrent independent deployments | Operational separation of runs | Concurrent use of the same validation identity is unsupported |

These findings informed the implementation and validation strategy.
The design prioritizes controlled changes, least privilege and
recoverability over unrestricted automation.

Additional reference:

- [Red Hat Enterprise Linux 9 - Using SELinux](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/index)

Related validation evidence:

- [Real deployment tests](evidence/Real-Deployment-Tests.md)

## 8. Testing and validation

### 8.1 Validation strategy

AccessBroker uses multiple levels of validation.

| Test level | Purpose |
|---|---|
| Unit tests | Validate isolated functions, boundaries and failure handling |
| Integration tests | Validate cooperating module components |
| Simulated scale tests | Validate concurrency, result completeness and failure isolation |
| Real server tests | Validate actual OpenSSH and Linux deployment behavior |
| Static analysis | Detect PowerShell syntax and analyzer findings |

Mocks are used to isolate external dependencies where appropriate.

Real integration tests complement mocked tests because
simulation alone cannot establish real operating system or
SSH compatibility.

### 8.2 Implemented validation coverage

| MVP area | Validated behavior |
|---|---|
| CA and issuance | Protected CA, authorized signing and issuance failure handling |
| Policy | User, fingerprint, principal, group and validity authorization |
| Registry | Persistence, serial allocation and validity tracking |
| Inventory | Required fields, invalid records and target isolation |
| Real deployment | Ubuntu and AlmaLinux configuration and authentication |
| Recovery | Controlled rollback and managed file restoration |
| Authorization | Correct certificate acceptance and cross-group rejection |
| Host identity | Incorrect host key rejection |
| Expiration | Expired certificate rejection |
| Preparation | Direct issuance results and isolated group failures |
| Agent lifecycle | Removal of deployment-owned certificates |
| Parallelism | Bounded concurrency and independent target results |
| Logging | Structured events, result correlation and concurrent writers |
| Preview | No certificate issuance or remote configuration modification |

### 8.3 Latest regression results

Validation completed on 26 December 2026:

| Control | Result |
|---|---|
| Pester tests | 1980 passed out of 1980 |
| Failed tests | 0 |
| Skipped tests | 0 |
| Inconclusive tests | 0 |
| PowerShell files inspected | 89 |
| Syntax errors | 0 |
| PSScriptAnalyzer findings | 0 |
| Linux helper syntax validation | Passed |

The complete suite includes nine additional certificate
preparation and validity tests and one concurrent logging
integration test introduced during phase 10.

These results demonstrate the tested behavior rather than
a guarantee of complete code coverage.

### 8.4 Real deployment validation

Real deployments were validated on Ubuntu Server 24.04
and AlmaLinux 9.

Phase 7 established the initial secure deployment workflow.

Phase 7.1 improved recovery handling after failed preparation.

Phase 8 validated real parallel deployment, controlled
rollback, administrative access and certificate group isolation.

Phase 10 revalidated public parallel deployment following
certificate lifecycle and logging improvements.

A real certificate issuance failure affected only its
dependent server group. A subsequent deployment successfully
completed on both distributions.

Both server environments passed managed file integrity
verification and SSH configuration validation.

### 8.5 Scale validation

The scale integration suite contains ten scenarios:

- 50 simulated targets with throttle limits 1, 5, 10 and 20.
- 100 simulated targets with throttle limits 1, 5, 10 and 20.
- 50 simulated targets with mixed failures.
- 100 simulated targets with mixed failures.

A complete scale test run processes 750 inventory records.

The tests validate result completeness, failure isolation,
rollback behavior, inventory ordering, bounded concurrency
and logging correlation.

Simulation evaluates orchestration rather than production
network throughput.

See [Phase 9 integration and scale test evidence](evidence/Phase9-Integration-Scale-Tests.md).

### 8.6 Continuous integration

GitHub Actions automatically executes the unit and integration
test suites on Ubuntu 24.04 using Pester 6.3.0.

The workflow runs on every push and can also be started manually.

The first successful CI execution produced the following results:

| Metric | Result |
|---|---:|
| Passed tests | 1980 |
| Failed tests | 0 |
| Skipped tests | 0 |
| Test execution time | 136.35 seconds |

The workflow uses read-only repository permissions and does not
require access to real deployment servers or operational SSH keys.

CI complements the real deployment validation rather than
replacing it.

See the [GitHub Actions workflow](../.github/workflows/pester.yml).

## 9. Extensibility

The component boundaries allow additional policies,
transport implementations, platform-specific behavior
and reporting without replacing the deployment workflow.

Previously identified optional extensions include:

- Legacy SSH key audit and controlled migration.
- Extended certificate audit and expiration reporting.
- Key Revocation Lists.
- Automatic certificate renewal.

Future extensions remain subject to scope and feasibility.

These extensions are not required for completion of the
approved MVP.

## 10. Current limitations

- The administrator and local runtime remain trusted.
- Real compatibility is validated on two Linux distributions.
- One active deployment run per validation key is recommended.
- Certificate validity is checked before real worker execution,
  but expiration can still occur during a deployment.
- Agent cleanup does not constitute certificate revocation.
- Abrupt process termination may prevent normal cleanup
  and leave an unfinished server transaction.
- Recovery depends on available administrative access.
- Logs are not immutable or tamper-proof.
- Simulated scale results cannot establish real production
  performance for 50 or 100 physical servers.

For initial server provisioning, operational restrictions and
manual recovery procedures, see
[Operational Guidance](Operational-Guidance.md).

## 11. Implementation status

The approved MVP is functionally implemented.

| Phase | Status |
|---|---|
| Certificate Authority and Policy Engine | Implemented |
| Certificate issuance and registry | Implemented |
| Inventory and transport | Implemented |
| Secure server deployment | Validated |
| Recovery handling | Validated for controlled failure scenarios |
| Parallel deployment | Validated |
| Integration and scale testing | Validated |
| Certificate lifecycle and logging hardening | Validated |
| Operational documentation | Completed |
| Continuous integration | Implemented and validated |

The core functionality and continuous integration workflow
have been implemented and validated.

Operational guidance documents server provisioning, current
limitations and manual recovery procedures.