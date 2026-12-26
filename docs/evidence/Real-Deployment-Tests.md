# AccessBroker – Real Deployment Test Evidence

## Test environment

- Administrative workstation: macOS, PowerShell 7.4 and OpenSSH.
- Real targets: Ubuntu Server 24.04 LTS and AlmaLinux 9.
- Transport: Real OpenSSH.

The following results summarize manually executed integration
tests and recorded terminal output.

Real infrastructure addresses, credentials and private keys
are excluded from this document.

## Phase 7 – Secure deployment

Implementation baseline: `f154a8d` (PR #9).

| Test | Ubuntu | AlmaLinux |
|---|---|---|
| Individual deployment | Passed | Passed |
| Public CSV deployment | Passed | Passed |
| Configuration validation | Passed | Passed |
| SSH service reload | Passed | Passed |
| Certificate authentication | Passed | Passed |
| Administrative authentication | Passed | Passed |
| Controlled rollback | Passed | Passed |
| File integrity after recovery | Passed | Passed |

Controlled rollback was triggered by an incorrect validation
certificate. Correct certificate login and administrative access
were verified after recovery.

## Phase 7.1 – Preparation failure

Implementation baseline: `9c24d90` (PR #10).

An invalid account configuration triggered a preparation failure
before server configuration changes.

| Result | Ubuntu | AlmaLinux |
|---|---|---|
| Status | Failed | Failed |
| Stage | PrepareDeployment | PrepareDeployment |
| BackupCreated | False | False |
| RollbackStatus | NotRequired | NotRequired |
| CleanupSucceeded | True | True |
| RecoveryConnectionClosed | True | True |

All six managed file hash comparisons passed. No unfinished
active transaction remained on either server.

## Phase 8 – Parallel deployment

Implementation baseline: `250f8a6` (PR #11).

ThrottleLimit: 2.

| Result | Ubuntu | AlmaLinux |
|---|---|---|
| Status | Succeeded | Succeeded |
| Stage | Complete | Complete |
| CertificateLoginSucceeded | True | True |
| AdminConnectionVerified | True | True |
| DurationMs | 6410 | 5988 |

### Certificate group isolation

| Target | group-a certificate | group-b certificate |
|---|---|---|
| Ubuntu | Accepted | Rejected |
| AlmaLinux | Rejected | Accepted |

### Parallel failure isolation

| Scenario | Ubuntu | AlmaLinux |
|---|---|---|
| Ubuntu certificate login failure | RolledBack | Succeeded |
| AlmaLinux certificate login failure | Succeeded | RolledBack |

Both required rollback operations reported Succeeded.

Subsequent checks confirmed administrative access, correct
certificate authentication, rejection of unauthorized certificates,
valid SSH configuration and eight successful managed file hash
comparisons.

## Phase 9 – Integration and security validation

Implementation baseline: `7a52f74` (PR #12).

Both real targets rejected incorrect host keys and expired
certificates.

See [Phase 9 integration and scale tests](Phase9-Integration-Scale-Tests.md)
for additional validation results.

## Phase 10 – Final technical validation

Implementation baseline: `d92a193` (PR #13).

### Preparation failure isolation

An incorrect CA passphrase caused certificate issuance to fail
for group-b.

| Result | Ubuntu | AlmaLinux |
|---|---|---|
| Status | Succeeded | Failed |
| Stage | Complete | Preparation |
| RollbackStatus | NotRequired | NotRequired |
| LogSucceeded | True | True |

The unrelated Ubuntu target completed successfully.
The failed group-b preparation did not require rollback because
its server deployment had not started.

### Successful parallel retry

ThrottleLimit: 2.

| Result | Ubuntu | AlmaLinux |
|---|---|---|
| Status | Succeeded | Succeeded |
| Stage | Complete | Complete |
| BackupCreated | True | True |
| ConfigurationValidated | True | True |
| ReloadSucceeded | True | True |
| CertificateLoginSucceeded | True | True |
| AdminConnectionVerified | True | True |
| RollbackStatus | NotRequired | NotRequired |
| CleanupSucceeded | True | True |
| RecoveryConnectionClosed | True | True |
| LogSucceeded | True | True |
| DurationMs | 6374 | 6077 |

Measured worker execution overlap: 6.077 seconds.

These durations describe worker execution, not the complete
interactive preparation and signing process.

### SSH agent cleanup

| Check | Mixed failure | Successful retry |
|---|---|---|
| Initial identities | 2 | 2 |
| Remaining identities | 2 | 2 |
| Remaining certificates | 0 | 0 |
| Original identities preserved | True | True |
| Companion certificate absent | True | True |
| Known hosts unchanged | True | True |

### Logging verification

| Event | Mixed failure | Successful retry |
|---|---|---|
| DeploymentStarted | 1 | 1 |
| DeploymentResult | 2 | 2 |
| DeploymentConfiguration | 1 | 2 |
| DeploymentRollback | 0 | 0 |
| DeploymentFinished | 1 | 1 |

Result correlation and controlled error reporting passed.

### Server integrity

All eight managed file hash comparisons passed.

Both servers retained valid SSH configuration and administrative
access. No unfinished active transactions remained.

## Regression results

| Phase | Passed Pester tests |
|---|---|
| Phase 7 | 1946 |
| Phase 7.1 | 1951 |
| Phase 8 | 1960 |
| Phase 9 | 1970 |
| Phase 10 | 1980 |

Final regression validation:

- 1980/1980 passing Pester tests.
- Zero failed, skipped or inconclusive tests.
- Zero syntax errors across 89 PowerShell files.
- Zero PSScriptAnalyzer findings.
- Successful Linux helper syntax validation.

## Limitations

These tests validate the implemented behavior on two authorized
Linux test servers.

Controlled rollback tests verify restoration to the known
configuration baseline.

Automatic recovery after abrupt client termination has not
been established.

Simulated scale tests do not represent production performance
on 100 real servers.

The results were obtained through local automated tests and
manual integration validation, not GitHub Actions.