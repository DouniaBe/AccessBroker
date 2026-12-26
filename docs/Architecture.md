
# AccessBroker – Architecture

**Version:** 0.4 | **Status:** Secure parallel deployment implemented and validated

This living document describes the approved architecture and its current implementation status. Sections describing incomplete workflows remain To-Be designs. Implementation and test findings refine the architecture without changing the approved MVP.

## 1. Purpose and Scope

AccessBroker is a PowerShell module for managing temporary SSH access across multiple Linux servers. A trusted administrator receives user public keys and issues short-lived OpenSSH certificates according to an access policy. This reduces the administrative burden of managing permanent keys individually on each server.

The module automates two processes: policy-based certificate issuance and secure, parallel deployment of SSH CA trust and principal authorization.

| MVP area | Intended capability |
|---|---|
| Certificate management | Create and protect a local CA, sign authorized keys, assign principals, validity and serial numbers. |
| Policy | Validate user/key associations, permitted principals, server groups and maximum validity. |
| Registry | Persist certificate metadata in JSON and list active and expired certificates. |
| Deployment | Read CSV targets, verify host identity, back up configuration, configure CA trust and principals, validate, reload and test actual certificate login. |
| Safety | Preserve administrative access and attempt recovery when changes fail. |
| Scale | Process targets concurrently with configurable throttling and per-target failure isolation. |
| Transport | Share deployment logic between real SSH and simulated responses. |
| Traceability and testing | Structured logs, per-server results, Pester, two real Linux distributions and 50–100 simulated targets. |

AccessBroker runs on a trusted administrative workstation using PowerShell 7 and OpenSSH. Ubuntu Server and AlmaLinux 9 are the intended real targets. No PowerShell installation is required on the targets. A GUI, public self-service portal, online CA service, Linux account provisioning and removal of existing permanent administrative keys are outside the mandatory scope.

## 2. System Architecture

### 2.1 Components and dependencies

```mermaid
flowchart TD
    Admin[Trusted Administrator] --> API[Public PowerShell Commands]
    Key[User Public Key] --> CM[Certificate Manager]
    API --> CM
    API --> OR[Deployment Orchestrator]
    API --> REG[Certificate Registry]
    PSD[Policy PSD1] --> PO[Policy Engine]
    CSV[Inventory CSV] --> IN[Inventory Manager]
    CM --> PO
    CM --> CA[Local SSH CA]
    CM --> REG
    REG --> JSON[Registry JSON]
    OR --> PO
    OR --> IN
    OR -->|Prepare validation certificates| CM
    OR --> DE[Per-Server Deployment]
    DE --> TR[Transport Contract]
    TR --> RT[Real OpenSSH Transport]
    TR --> ST[Simulated Transport]
    RT --> U[Ubuntu]
    RT --> A[AlmaLinux]
    ST --> SIM[Controlled Server Responses]
    CM --> LOG[Structured Logging]
    OR --> LOG
    DE --> LOG
```

| Component | Responsibility |
|---|---|
| Certificate Manager | CA initialization, signing, certificate inspection; delegates authorization and persistence. |
| Policy Engine | Load and validate PSD1; authorize requests before signing; resolve group/account mappings. |
| Inventory Manager | Parse and validate CSV targets and group references. |
| Certificate Registry | Reserve serial numbers, persist certificate records and calculate validity status. |
| Deployment Orchestrator | Prepare target contexts, coordinate workers, aggregate results and events. |
| Per-Server Deployment | Execute the safe configuration and recovery workflow for one target. |
| Transport | Execute commands, transfer files and test authentication through real or simulated operations. |
| Logging | Create sanitized events and persist them through a controlled writer. |

PowerShell coordinates operations; OpenSSH performs cryptographic signing and SSH communication. The CA private key never leaves the administrative environment. Components exchange explicit inputs and structured results rather than uncontrolled shared mutable state.

## 3. Module Structure

### 3.1 Proposed repository layout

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
│       ├── Certificate/
│       ├── Policy/
│       ├── Inventory/
│       ├── Registry/
│       ├── Deployment/
│       ├── Transport/
│       └── Logging/
├── config/
│   ├── Policy.example.psd1
│   └── Inventory.example.csv
├── tests/
│   ├── Unit/
│   └── Integration/
├── examples/
├── docs/Architecture.md
├── evidence/
├── .gitignore
└── README.md
```

The manifest declares module metadata, PowerShell requirements and exported commands. The root module loads public and private functions. Public commands validate parameters and coordinate internal operations; private functions implement reusable logic. The parallel orchestration logic belongs to the deployment component, not a separate application.

### 3.2 Internal function responsibilities

The following names are proposed implementation contracts, not existing functions. Exact signatures and file organization will be refined as code is developed.

| Area | Candidate private functions | Main inputs and outputs |
|---|---|---|
| Certificate | `Initialize-ABCA`, `Invoke-ABSigning`, `Get-ABCertificateMetadata` | CA path or authorized request → key metadata or certificate metadata |
| Policy | `Import-ABPolicy`, `Test-ABCertificateRequest` | PSD1 or request → validated policy or authorization decision |
| Inventory | `Import-ABInventory` | CSV and policy → valid targets and validation errors |
| Registry | `Read-ABRegistry`, `Reserve-ABSerial`, `Save-ABRegistry` | Runtime path and records → serial or persisted registry |
| Deployment | `Invoke-ABServerDeployment`, `Restore-ABServerConfiguration` | Target context → deployment or recovery result |
| Transport | `Invoke-ABTransportOperation` | Mode, operation and target context → transport result |
| Logging | `Write-ABLogEvent` | Sanitized event → persistence outcome |

### 3.3 Runtime storage

Operational data is stored outside the repository, by default under `~/.accessbroker/`.

```text
~/.accessbroker/
├── ca/
│   ├── ca_key
│   └── ca_key.pub
├── certificates/
├── registry/certificates.json
├── logs/
├── config/
│   ├── Policy.psd1
│   └── Inventory.csv
└── ssh/known_hosts
```

Administrative and validation private keys remain separately controlled by the administrator. User private keys are never collected by certificate issuance. Only synthetic configuration and sanitized evidence belong in the public repository.

## 4. Interfaces and Data Structures

### 4.1 Public interface

The following table describes the intended public interface. Six public commands have been implemented, including Invoke-ABDeployment. Parallel deployment is implemented with bounded concurrency. Consult Get-Help for the current implemented parameter contracts. Required parameters are listed separately from optional parameters. `RuntimePath` defaults to the protected runtime directory where applicable.

| Command | Required parameters | Optional parameters | Output |
|---|---|---|---|
| `New-ABCertificateAuthority` | None | RuntimePath | CA public key path, fingerprint and initialization result |
| `New-ABCertificate` | UserName, PublicKeyPath, Principal, Group, ValidityMinutes | RuntimePath, PolicyPath | Certificate record |
| `Get-ABCertificate` | None | Serial, UserName, Principal, Group, Status, RuntimePath | Certificate records |
| `Test-ABPolicy` | PolicyPath | None | Validation result with errors and warnings |
| `Test-ABInventory` | InventoryPath, PolicyPath | TransportMode | Valid targets, invalid targets, errors and warnings |
| `Invoke-ABDeployment` | InventoryPath, PolicyPath | RuntimePath, ValidationUserName, ValidationAccount, ValidationKeyPath, KnownHostsPath, SimulatedPlatform, ThrottleLimit, SimulatedDelayMilliseconds, SimulatedFailureHosts, TimeoutSeconds, ConnectTimeoutSeconds, TransportMode | Per-target deployment results |

Real deployment requires an explicitly authorized validation identity and corresponding private key for each required group/account test. The proposed validation parameters identify a single identity; if one identity cannot cover the inventory, the implementation must resolve group-specific validation contexts or use separate deployment invocations. It must not bypass policy to create test certificates.

Implemented defaults: `ThrottleLimit = 5`, `TimeoutSeconds = 30`, `ConnectTimeoutSeconds = 10`, `TransportMode = Real`. ThrottleLimit accepts values from 1 to 32. The default is configurable and is not claimed to be an optimal performance setting. Timeouts apply to individual transport operations, not the entire deployment transaction.

Commands use approved PowerShell verbs, `[CmdletBinding()]`, parameter validation, comment-based help and structured objects. Mutating commands support `ShouldProcess` (`-WhatIf`, `-Confirm`) where applicable. Preview must not create keys, reserve serials, issue certificates, change remote configuration or write operational state. Confirmation is resolved before parallel workers start.

Invalid global inputs stop the operation. Target-specific failures return structured results. Native command exit codes and error output are explicitly evaluated; a successful process exit alone is not proof of certificate authentication.

Illustrative current usage (consult Get-Help for the implemented command parameters):

```powershell
New-ABCertificateAuthority
Test-ABPolicy -PolicyPath './Policy.psd1'
New-ABCertificate -UserName alice -PublicKeyPath './alice.pub' `
    -Principal team-a -Group group-a -ValidityMinutes 30 `
    -PolicyPath './Policy.psd1'
Get-ABCertificate -Status Active
Test-ABInventory -InventoryPath './Inventory.csv' -PolicyPath './Policy.psd1'
Invoke-ABDeployment -InventoryPath './Inventory.csv' `
    -PolicyPath './Policy.psd1' -WhatIf
$results = Invoke-ABDeployment -InventoryPath './Inventory.simulated.csv' `
    -PolicyPath './Policy.psd1' -TransportMode Simulated
$results | Group-Object Status
```

### 4.2 Access policy (PSD1)

Load data using `Import-PowerShellDataFile`, not by executing the policy as a script. The schema associates each user with verified public key fingerprints and permitted group/principal/duration combinations. Group definitions map existing Linux accounts to authorized principals.

```powershell
@{
    SchemaVersion = 1
    Users = @{
        alice = @{
            PublicKeyFingerprints = @('SHA256:EXAMPLE_ALICE_FINGERPRINT')
            Permissions = @(
                @{ Group = 'group-a'; Principal = 'team-a'; MaxValidityMinutes = 60 }
            )
        }
        bob = @{
            PublicKeyFingerprints = @('SHA256:EXAMPLE_BOB_FINGERPRINT')
            Permissions = @(
                @{ Group = 'group-b'; Principal = 'team-b'; MaxValidityMinutes = 120 }
            )
        }
    }
    ServerGroups = @{
        'group-a' = @{ Accounts = @{ accessuser = @('team-a') } }
        'group-b' = @{ Accounts = @{ accessuser = @('team-b') } }
    }
}
```

Fingerprints are placeholders, not valid operational values. The administrator establishes the user-to-key association through a trusted process. The module calculates the fingerprint from the supplied key rather than trusting a caller-provided value.

Reject unknown users, mismatched keys, unauthorized group/principal combinations, missing account mappings and durations that are non-positive or exceed the applicable limit. Reject invalid policy structure before dependent operations begin. Principal reuse across groups must not unintentionally expand access.

### 4.3 Server inventory (CSV)

```csv
Host,Port,AdminUser,KeyPath,Group
ubuntu.example.test,22,admin,/example/keys/admin_key,group-a
alma.example.test,22,admin,/example/keys/admin_key,group-b
```

| Field | Type and meaning |
|---|---|
| Host | String; hostname or IP address |
| Port | Integer; 1–65535 |
| AdminUser | String; existing administrative account |
| KeyPath | String; local administrative SSH identity path |
| Group | String; group defined in the policy |

Missing required columns or duplicate host/port combinations stop deployment. Invalid individual rows receive explicit failure results and are not submitted to workers. Real-mode validation checks local identity paths; connectivity, host identity and sudo permissions are checked during remote preflight. Simulation does not require real keys or reachable hosts. Host aliases that refer to the same machine may require administrator verification.

### 4.4 Certificate request and registry

The internal request contains `UserId`, `PublicKeyPath`, calculated `PublicKeyFingerprint`, `Principal`, `Group` and integer `ValidityMinutes`.

The JSON registry records certificate metadata and persistent serial allocation state. Example (synthetic values):

```json
{
  "SchemaVersion": 1,
  "NextSerial": 1002,
  "Certificates": [
    {
      "Serial": 1001,
      "UserId": "alice",
      "PublicKeyFingerprint": "SHA256:EXAMPLE_ALICE_FINGERPRINT",
      "Principal": "team-a",
      "Group": "group-a",
      "ValidFromUtc": "2026-12-08T10:00:00Z",
      "ValidToUtc": "2026-12-08T10:30:00Z",
      "IssuedAtUtc": "2026-12-08T10:00:00Z",
      "CertificatePath": "certificates/alice-1001-cert.pub"
    }
  ]
}
```

Serial numbers are unique within the managed CA. Reserve and persist the next serial before signing; do not reuse it after failure. Serialize registry writes and use temporary files with atomic replacement where supported. An existing CA with missing or corrupt registry state must not silently restart serial allocation. The exact JSON representation must preserve integer precision for supported serial values.

Validity is calculated from UTC timestamps: `NotYetValid` before the start, `Active` from the start until the end, and `Expired` at or after the end. An active record does not guarantee that a target trusts or authorizes the certificate.

### 4.5 Operation results

Use structured PowerShell objects with consistent field names; concrete type implementation is deferred until coding.

| Contract | Fields |
|---|---|
| Transport result | Host, Operation, Success, ExitCode (nullable integer), StandardOutput, StandardError, TimedOut, DurationMs |
| Deployment result | OperationId, Host, Port, Group, TransportMode, Status, Stage, BackupCreated, ConfigurationValidated, ReloadSucceeded, CertificateLoginSucceeded, RollbackStatus, ErrorMessage, StartedAtUtc, FinishedAtUtc, DurationMs |
| Validation result | IsValid, Errors, Warnings; inventory additionally includes ValidTargets and InvalidTargets |

Deployment check fields are nullable booleans: null means not executed, false means attempted and failed, true means successful. Error messages are sanitized. Timing fields use UTC timestamps and elapsed milliseconds.

| Deployment status | Meaning |
|---|---|
| Succeeded | All required deployment and authentication checks passed. |
| Failed | Operation failed without requiring rollback. |
| RolledBack | Deployment failed; restoration was verified. |
| RollbackFailed | Deployment failed; recovery failed or could not be verified. |
| Skipped | Execution was intentionally prevented, including preview. |

`RollbackStatus` is `NotRequired`, `Succeeded` or `Failed`. Real and simulated results are explicitly distinguished. A successful rollback is not a successful deployment.

### 4.6 Logging contract

The intended format is JSON Lines, one complete JSON object per line. Each event identifies the operation, UTC timestamp, severity, component, event type and sanitized message; target, serial and transport mode are included when applicable.

```json
{"TimestampUtc":"2026-12-08T10:00:00Z","OperationId":"example-001","Level":"Information","Component":"Certificate","Event":"CertificateIssued","Host":null,"Serial":1001,"TransportMode":null,"Message":"Certificate issued successfully."}
```

Record issuance, configuration changes, successful and failed deployments, errors and recovery attempts. Raw transport output is not automatically persisted. Logging failures must be surfaced, not silently treated as successful logging.

## 5. Core Workflows

### 5.1 CA initialization and certificate issuance

CA initialization checks OpenSSH prerequisites and existing CA/registry state, obtains approval for changes, creates protected storage and generates a passphrase-protected CA key pair using `ssh-keygen`. Verify permissions and public key fingerprint before reporting success. Existing or inconsistent CA material must not be overwritten. Initialize the registry only when appropriate for a new CA.

Certificate issuance follows the workflow below. Agent-based signing using `ssh-keygen -U` will be investigated; interactive passphrase entry remains the fallback.

```mermaid
flowchart TD
    A[Certificate Request] --> B[Validate Policy and Public Key]
    B --> C{Authorized?}
    C -->|No| X[Reject and Record Reason]
    C -->|Yes| D{Execution Approved?}
    D -->|No| Y[Preview or Skip]
    D -->|Yes| E[Verify CA and Reserve Serial]
    E --> F[Sign Public Key with ssh-keygen]
    F --> G[Inspect Certificate Metadata]
    G --> H{Signing and Metadata Valid?}
    H -->|No| Z[Report Issuance Failure]
    H -->|Yes| I[Persist Registry Record]
    I --> J{Registration Successful?}
    J -->|No| Z
    J -->|Yes| K[Log and Return Certificate Record]
```

Inspect the generated principal, serial, validity and signing CA before registration. A failed signing or registration must not return a successful certificate artifact. A generated but unregistered certificate must be withheld; this is not cryptographic revocation. Inspection commands load the registry, calculate current validity and return filtered records without signing new certificates.

### 5.2 Deployment preparation

Load and validate policy and inventory; resolve transport and local prerequisites; determine account/principal mappings; evaluate preview and confirmation. For real execution, prepare authorized validation certificates and the CA public key before starting workers. Build one target-specific context per eligible row, including the host, administrative identity, group mapping, validation identity, timeout and transport mode.

Simulated execution uses controlled responses and must not issue operational certificates, modify the real registry or contact real servers.

### Phase 7 and 8 implementation notes

- Public deployment processes validated targets in parallel.
  ThrottleLimit bounds concurrent workers; a value of 1 provides sequential execution.
- Invalid inventory records are isolated from valid records.
  Invalid global inputs still stop the entire operation.
- Validation certificates are prepared per authorized group
  before server deployment begins.
- The Linux deployment helper is provided in
  `remote/accessbroker-deploy`.
- Host key trust requires prior independent verification.
- Recovery uses a preserved administrative SSH connection.
  A failed rollback preserves available recovery access.
- Real integration validation succeeded on Ubuntu and AlmaLinux.
- Controlled certificate-login failures on both distributions triggered
  successful rollback, with matching managed file hashes and
  restored login checks.
- Parallel processing is implemented and validated. Scale validation with 50 and 100 simulated targets remains pending.

### 5.3 Safe per-server deployment

| Stage | Required behavior |
|---|---|
| Preflight | Verify connectivity, trusted host key, administrative authentication, OS/OpenSSH, existing accounts, non-interactive sudo and current configuration. |
| Recovery preparation | Establish and preserve a usable administrative connection; back up all affected files and record previously absent files; verify recovery artifacts. |
| Apply | Transfer CA public key, configure `TrustedUserCAKeys` and `AuthorizedPrincipalsFile`, apply account-specific principals, ownership and permissions. |
| Validate | Run `sshd -t` before reload; inspect effective configuration where needed to confirm intended trust and principal settings. |
| Reload | Reload the appropriate SSH service and capture its result. |
| Authenticate | Perform actual certificate login for the intended account; verify a separate new administrative connection. |
| Complete | Record result and release resources, preserving available recovery access if recovery failed. |

```mermaid
flowchart TD
    A[Remote Preflight] --> B{Prerequisites Valid?}
    B -->|No| F[Failed]
    B -->|Yes| C[Preserve Admin Connection and Verify Backups]
    C --> D{Recovery Ready?}
    D -->|No| F
    D -->|Yes| E[Apply CA Trust and Principals]
    E --> G{Changes Applied?}
    G -->|No| R[Attempt Recovery]
    G -->|Yes| H[Validate with sshd -t and Effective Configuration]
    H --> I{Valid?}
    I -->|No| R
    I -->|Yes| J[Reload SSH Service]
    J --> K{Reload Successful?}
    K -->|No| R
    K -->|Yes| L[Test Certificate Login]
    L --> M{Certificate Accepted?}
    M -->|No| R
    M -->|Yes| N[Verify New Administrative Connection]
    N --> O{Admin Access Available?}
    O -->|No| R
    O -->|Yes| S[Succeeded]
    R --> T{Recovery Verified?}
    T -->|Yes| U[RolledBack]
    T -->|No| V[RollbackFailed]
    F --> W[Record Outcome and Release Resources]
    S --> W
    U --> W
    V --> X[Record Critical Failure and Preserve Available Recovery Access]
```

The existing administrative connection must remain usable for recovery commands; unrelated SSH invocations alone do not satisfy this requirement. Do not modify configuration if recovery preparation fails. Preserve unrelated configuration and existing administrative authentication. Prefer isolated managed configuration where supported; verify include ordering, effective settings and distribution-specific behavior before choosing exact paths. Repeated deployment should avoid unnecessary duplicate configuration.

Certificate login must prove acceptance of the intended certificate, not merely a successful SSH connection. Use a controlled validation identity and prevent or detect fallback to ordinary public key, password or keyboard-interactive authentication. Verify the authentication method using appropriate client/server evidence. Exact OpenSSH options require a proof of concept.

Recovery preserves the original error, restores affected files and metadata, removes files created exclusively by the failed deployment, validates restored configuration, reloads when necessary and verifies administrative access. If recovery cannot be verified, report `RollbackFailed` and preserve available recovery access for administrator intervention. Recovery is a supporting safety mechanism, not a separate public feature or a guarantee against lockout.

### 5.4 Transport abstraction and parallel execution

The transport contract provides operations to open an administrative connection, execute a remote command, transfer a file, test certificate authentication and close a connection. Real transport uses `ssh` and `scp`, captures exit codes and output, enforces host verification and applies operation timeouts. Simulated transport returns compatible controlled results, including connection, permission, validation, authentication, timeout and recovery failures.

```mermaid
flowchart TD
    A[Validated Targets and Contexts] --> B[ForEach-Object -Parallel]
    T[ThrottleLimit] --> B
    B --> W1[Worker 1]
    B --> W2[Worker 2]
    B --> WN[Worker N]
    W1 --> D1[Per-Server Workflow]
    W2 --> D2[Per-Server Workflow]
    WN --> DN[Per-Server Workflow]
    D1 --> C[Common Transport Contract]
    D2 --> C
    DN --> C
    C --> R[Real SSH]
    C --> S[Simulated Responses]
    R --> O[Per-Target Results and Events]
    S --> O
    O --> P[Parent Result Aggregation and Log Writer]
```

Use PowerShell 7 `ForEach-Object -Parallel -ThrottleLimit` with a small worker block delegating to the per-server function. Each worker receives an independent target context. Runspaces do not automatically inherit caller functions or module state. Each worker imports the module and invokes the private deployment function through module scope. This approach has been validated with simulated and real targets.

Certificate signing and registry updates occur outside workers. Workers return structured results. The parent process derives sanitized deployment events from completed results and writes them centrally, avoiding concurrent worker log writes. Critical recovery failures must be surfaced promptly; the recovery connection lifecycle must not depend on a worker remaining alive after it returns. This mechanism requires practical validation.

One target failure must not stop unrelated targets. Unexpected worker failures must be represented in the final overview; global failures that make further execution unsafe are handled separately. Every inventory row must have a result when the operation completes normally, including invalid or skipped targets. Measure throttle enforcement and result completeness with both successful and failing simulated responses.

## 6. Security Architecture

### 6.1 Trust model

The administrator operates AccessBroker from a trusted workstation. The local CA signs authorized user public keys. Target Linux servers receive only the CA public key and the appropriate authorized principal configuration.

```mermaid
flowchart TD
    subgraph AdminEnvironment["Trusted Administrative Environment"]
        Admin[Administrator] --> AB[AccessBroker]
        Policy[Access Policy] --> AB
        AB --> CA[Protected CA Private Key]
        AB --> Registry[Certificate Registry and Logs]
    end

    subgraph UserEnvironment["User Environment"]
        PublicKey[User Public Key]
        PrivateKey[User Private Key]
        Certificate[Signed SSH Certificate]
        Client[SSH Client]
        PrivateKey -->|Local Signature| Client
        Certificate --> Client
    end

    subgraph ServerEnvironment["Target Linux Server"]
        Trust[Trusted CA Public Key]
        Principals[Authorized Principals]
        Auth[OpenSSH Authentication]
        Trust --> Auth
        Principals --> Auth
    end

    PublicKey --> AB
    AB --> Certificate
    AB -->|Deploy CA Public Key| Trust
    AB -->|Deploy Authorized Principals| Principals
    Client -->|Certificate and Signature| Auth
```

The user's private key remains under the user's control. The SSH client proves possession of the private key through a signature rather than transmitting the private key to the server. The server validates the certificate against its trusted CA and the principals permitted for the target account.

OpenSSH certificates do not contain an AccessBroker server-group authorization field. Group restrictions depend on the policy and server-side principal configuration together. For example, a certificate with `team-a` is accepted for an account authorizing `team-a` in group A but rejected by an account authorizing only `team-b` in group B, even when both trust the same CA. This behavior must be tested on real targets. Deliberately shared principals may grant cross-group access and must be explicitly authorized.

### 6.2 Controls and residual risks

| Risk | Intended control and limitation |
|---|---|
| CA compromise or loss | Passphrase, restrictive permissions, protected local storage, no accidental overwrite. Compromise may require manual removal/replacement of CA trust; protection is not a guarantee. |
| Unauthorized issuance | Trusted administrator, verified user/key association, validated policy and fail-closed authorization before signing. |
| Server impersonation | Independently verify host fingerprints and populate dedicated `known_hosts`; reject unknown or changed keys. Never disable verification. |
| Excessive privileges | Preconfigured limited non-interactive sudo; verify required operations using `sudo -n`. Do not embed passwords or rely on unrestricted root access. |
| Administrative lockout | Preserve usable recovery access, verified backups, validation before reload, real authentication checks and recovery attempts. |
| Secret exposure | Keep runtime files outside Git; restrict permissions; sanitize logs and evidence. Git ignore rules are supplementary, not a security boundary. |
| Expired or compromised user key | Short certificate validity limits new authentication; existing sessions are not automatically terminated. Immediate KRL revocation is optional. |
| Concurrent state corruption | Serialized registry updates, isolated worker contexts and controlled log persistence. |

Exact sudo allowlists, configuration paths, SELinux requirements and recovery mechanisms must be confirmed on the authorized test infrastructure. If prerequisites cannot be established, the affected deployment must stop before making changes. Logs support traceability but are not claimed to be immutable or tamper-proof.

## 7. Design Decisions

The following choices are based on the approved proposal and remain subject to technical validation.

| Decision | Alternatives considered | Rationale and trade-off |
|---|---|---|
| PowerShell 7 module | Separate scripts | Reusable functions, standard command interface and native parallelism; requires clear module boundaries. |
| Native OpenSSH | Posh-SSH, PowerShell Remoting over SSH, Ansible | Native certificate support without PowerShell on targets; requires explicit process and error handling. Posh-SSH capabilities will be investigated and tested where possible. Remoting requires target-side PowerShell; Ansible shifts automation outside PowerShell. |
| `ssh-keygen` | Custom .NET signing | Reuse existing OpenSSH certificate functionality rather than implementing cryptographic formats. |
| Local CA | Vault, step-ca, Teleport | Avoid additional online services and broader access-platform complexity; local CA protection becomes critical. |
| PSD1, CSV and JSON | External database or additional configuration dependencies | Native/simple configuration and persistent metadata; file validation and coordinated writes are required. |
| Real/simulated transport | Separate deployment implementations | Reuse the same decision logic and test controlled failures; compatible contracts are required. |
| `ForEach-Object -Parallel` | Sequential execution, jobs, custom runspaces | Native bounded concurrency with less custom scheduling code; runspace initialization and state isolation require validation. |
| Controlled deployment | Direct configuration edits | Reduce lockout risk through validation and recovery; adds operational steps and cannot guarantee recovery after loss of all access. |

### 7.1 Technical references

The following references are inherited from the approved proposal and serve as the starting point for implementation research. Their applicability to the installed versions must be verified during development.

- [OpenSSH ssh-keygen manual](https://man.openbsd.org/ssh-keygen)
- [OpenSSH sshd_config manual](https://man.openbsd.org/sshd_config)
- [Posh-SSH repository](https://github.com/darkoperator/Posh-SSH)
- [Vault SSH signed certificates](https://developer.hashicorp.com/vault/docs/secrets/ssh/signed-ssh-certificates)
- [Smallstep step-ca documentation](https://smallstep.com/docs/step-ca/)
- [Teleport authentication architecture](https://goteleport.com/docs/reference/architecture/authentication/)
- [PowerShell remoting over SSH](https://learn.microsoft.com/en-us/powershell/scripting/learn/remoting/ssh-remoting-in-powershell-core?view=powershell-7)
- [Ansible documentation](https://docs.ansible.com/ansible/latest/)

## 8. Testing, Extensibility and Limitations

### 8.1 Validation strategy

Pester unit and component tests validate isolated functions, positive/negative cases, boundaries and failure handling. Mock external dependencies where appropriate. Real integration tests validate actual OpenSSH behavior; mocks cannot replace them. Use isolated temporary storage and dedicated test identities, and explicitly select tests that modify authorized infrastructure.

| MVP area | Planned evidence |
|---|---|
| CA and signing | No overwrite, protected key, valid principal/serial/lifetime, signing errors, agent investigation and fallback. |
| Policy | Authorized requests accepted; invalid user/key/principal/group/duration rejected before signing. |
| Registry | Persistence, unique serials, failure handling and active/expired status. |
| Inventory and transport | Required columns, invalid rows, duplicates, unknown/changed host keys, timeout and exit-code handling. |
| Real deployment | Ubuntu and AlmaLinux: verified preflight, backup, trust/principal configuration, `sshd -t`, reload, actual certificate login and continued admin access. |
| Authorization | Valid certificate accepted on authorized group and rejected on unauthorized group; expired certificate rejected for new authentication. |
| Recovery | Simulated failures at each critical stage; controlled real failure tests only after recovery access is verified. |
| Parallelism | Two real targets plus 50 and 100 simulated targets; throttle enforcement, failure isolation, result completeness and duration. |
| Logging and preview | Required events, valid JSON Lines, no secrets, controlled persistence and no operational mutations in `-WhatIf`. |

The intended distributions are Ubuntu 24.04 and AlmaLinux 9; actual versions, OpenSSH versions, credentials, verified host fingerprints, sudo rights and recovery access must be confirmed. SELinux is an explicit compatibility consideration for AlmaLinux.

### 8.2 Evidence and validation status

Link each approved MVP requirement to its implementation, applicable tests and sanitized evidence using the project MVP checklist. Record `Not Executed`, `Passed`, `Failed` or `Blocked` for each test. A requirement is validated only after all applicable tests pass and evidence is available. The README and usage examples must reflect actual command behavior.

| Design area | Current status |
|---|---|
| Public interface and data contracts | All six current public commands implemented, including the parallel deployment interface |
| CA signing and agent compatibility | Certificate authority, signing and agent-assisted certificate authentication implemented and validated on both Linux distributions |
| Real deployment and recovery | Secure deployment validated on Ubuntu and AlmaLinux; controlled rollback validated on Ubuntu and AlmaLinux |
| Runspace initialization and concurrency | Parallel orchestration validated; 50 and 100 simulated target scale tests pending |
| Pester and security validation | Phase 8 baseline: 1,960 passing Pester tests; real parallel deployment and controlled recovery validated; larger scale tests pending |

Simulation evaluates orchestration, not production network throughput or compatibility with untested distributions.

### 8.3 Extensibility

Component boundaries allow additional policy rules, transport implementations, distribution-specific operations and reporting without replacing the core deployment workflow. New behavior should reuse validation, structured results, logging and tests.

The five approved optional extensions, in priority order, are:

1. Automated Pester execution through GitHub Actions.
2. Legacy SSH key audit and controlled migration: read-only audit first; any removal requires backup, preview, verified certificate login and protection of administrative access.
3. Extended certificate audit and expiration reporting.
4. Certificate revocation through OpenSSH Key Revocation Lists (KRL), distributed using the deployment mechanism.
5. Automatic renewal of near-expiry certificates after policy validation.

These are not mandatory MVP features. Implement them only after the core requirements are complete and validated, subject to time and feasibility.

### 8.4 Open technical decisions and limitations

Before committing to environment-specific implementation details, validate:

- Installed PowerShell/OpenSSH versions, signing options and agent behavior.
- Account-specific principal authorization, effective SSH configuration and certificate-only login verification.
- Distribution-specific service names, configuration layout, ownership, SELinux and least-privilege sudo.
- A persistent usable recovery channel and its lifetime across worker completion or failure.
- Module initialization in parallel runspaces, timeout behavior, registry consistency and controlled logging.

The trusted administrator model, local file storage, central CA and limited real distribution coverage define the MVP boundaries. Recovery depends on available administrative access; certificate expiry does not end existing sessions. Independent console access or snapshots may assist manual recovery where available.

The architecture will be updated as these decisions are validated and implementation details become concrete. The approved MVP remains unchanged.
