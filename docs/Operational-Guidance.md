# AccessBroker – Operational Guidance

## 1. Purpose

This document describes the administrative prerequisites,
operational limitations and manual recovery procedures for
AccessBroker.

The procedures are intended for authorized administrators
responsible for the target infrastructure.

## 2. Initial server provisioning

### 2.1 Why manual provisioning is required

AccessBroker deliberately separates initial server provisioning
from routine automated deployment.

The deployment helper performs security-sensitive operations
involving SSH configuration, certificate trust, backups,
service reloads and recovery.

Allowing the automation process to install or replace its own
privileged helper would require additional administrative rights
and introduce a broader trust boundary.

Instead, a trusted administrator installs and reviews the helper
before AccessBroker is permitted to use it.

This ensures that privileged operations remain restricted to
an explicitly approved interface.

### 2.2 Provisioning checklist

Before performing a real deployment:

1. Verify the identity of the target SSH server independently.
2. Establish working administrative SSH access.
3. Preserve an independent administrative recovery mechanism.
4. Review the supplied deployment helper.
5. Back up any existing helper and related configuration before
   replacing them.
6. Install the helper at `/usr/local/sbin/accessbroker-deploy`
   with root ownership and permissions `0755`.
7. Configure only the required restricted sudo permissions.
8. Validate the sudoers configuration using `visudo`.
9. Restore appropriate SELinux contexts where applicable.
10. Verify the installed helper and administrative connectivity.

The helper must not be writable by the deployment operator.

Follow the installation prerequisites and restricted sudo
configuration documented in the
[README](../README.md#server-provisioning).

The authorized deployment operator can perform a basic
configuration validation using:

```bash
sudo -n /usr/local/sbin/accessbroker-deploy validate
```

This validates SSH configuration syntax but does not replace
authentication tests or the verification of administrative access.

If provisioning fails, stop before starting a deployment.
An authorized administrator must correct the prerequisites.
Do not bypass host verification, disable SELinux or grant
unrestricted passwordless sudo to make validation succeed.

## 3. Client interruption

### 3.1 Operational limitation

During ordinary execution and handled failures, AccessBroker
attempts to complete or roll back server transactions and clean
up deployment-owned SSH agent identities.

Abrupt termination of the local PowerShell process, loss of
network connectivity or failure of the administrative workstation
may prevent these operations from completing.

A server-side operation may continue after the client disconnects.

Automatic crash recovery is not guaranteed.

### 3.2 Inspecting the affected server

Before attempting manual recovery:

1. Stop initiating new deployments to the affected target.
2. Preserve any existing administrative recovery session.
3. Establish access through a separate trusted administrative
   connection or server console.
4. Review the deployment results, available logs and transaction
   information.
5. Determine whether the interrupted operation is still running.

A privileged administrator can inspect the transaction state:

```bash
sudo ls -ld -- /etc/ssh/.accessbroker-state
sudo ls -ld -- /etc/ssh/.accessbroker-state/active
sudo ls -la -- /etc/ssh/.accessbroker-state/active
```

If an active transaction exists, verify that its directory and
metadata are genuine root-managed entries and are not symbolic links.

Only after verifying their integrity, inspect the transaction
identifier and phase:

```bash
sudo cat -- /etc/ssh/.accessbroker-state/active/id
sudo cat -- /etc/ssh/.accessbroker-state/active/phase
```

These inspection commands require a separately authorized
administrator. They are not additional commands that must be
granted to the restricted deployment operator.

Identify the transaction associated with the interrupted deployment.
Do not assume that every active transaction belongs to the failed
client.

### 3.3 Recovering a confirmed interrupted transaction

Only attempt this procedure when:

- The transaction belongs to the interrupted deployment.
- No legitimate deployment is still using the transaction.
- Administrative recovery access is available.
- The transaction metadata and recovery artifacts have been reviewed.

For a confirmed active transaction requiring rollback, the existing
helper supports the following command.

Replace the placeholder with the verified transaction identifier:

```bash
transaction_id='REPLACE_WITH_VERIFIED_TRANSACTION_ID'

if [[ "$transaction_id" =~ ^[0-9a-f]{32}$ ]]; then
    sudo -n /usr/local/sbin/accessbroker-deploy rollback "$transaction_id"
else
    echo 'Invalid transaction identifier. Recovery not started.'
fi
```

The helper performs its own transaction and locking checks.

If another operation is still running, allow that operation to
finish and reassess the situation. Never remove the lock file
to force recovery.

A successful rollback is indicated by the helper response:

```text
AB_ROLLBACK_SUCCEEDED
```

The marker `AB_NO_ACTIVE_TRANSACTION` does not independently
prove that configuration is unchanged or that rollback succeeded.

When no matching active transaction exists, inspect the available
evidence and current server configuration before deciding whether
another deployment is safe.

### 3.4 Post-recovery verification

After recovery, validate the restored SSH configuration:

```bash
sudo -n /usr/local/sbin/accessbroker-deploy validate
```

Check the relevant SSH service.

Ubuntu:

```bash
systemctl is-active ssh.service
```

AlmaLinux:

```bash
systemctl is-active sshd.service
```

Additional verification:

- Establish a new independent administrative SSH connection.
- Verify that the expected certificate trust configuration is
  present or has been restored to its previous state.
- Confirm that no unresolved active transaction remains.
- Review recovery results and relevant server logs.
- Investigate any unexpected changes before retrying deployment.

If recovery fails or cannot be verified, preserve the available
administrative access and escalate to the infrastructure
administrator.

Do not delete transaction directories, backups or recovery
metadata to bypass a failed deployment.

## 4. Concurrent deployment runs

### 4.1 Supported parallel execution

AccessBroker supports parallel deployment to multiple servers
within a single deployment run.

The `ThrottleLimit` parameter limits the number of workers
that may execute concurrently.

Server-side transaction locking protects critical configuration
operations against conflicting modifications.

### 4.2 Independent runs using the same validation key

Independent deployment runs must not use the same validation
key simultaneously.

A temporary companion certificate can be created beside the
validation private key using the following naming convention:

```text
<validation-key>-cert.pub
```

Two independent runs using the same key can therefore encounter
conflicting companion certificate paths or SSH agent identities.

AccessBroker refuses to overwrite an existing companion file,
but this protection does not constitute a complete cross-process
deployment lock.

The recommended operating procedure is to complete one deployment
run before starting another run using the same validation identity.

### 4.3 Resolving a concurrent-run conflict

If a conflict occurs:

1. Do not start additional deployments using the same key.
2. Identify the running PowerShell processes and their associated
   deployment operations.
3. Allow legitimate operations to finish.
4. Inspect the affected server transaction state.
5. Check whether temporary companion certificates and agent
   identities remain from an interrupted operation.
6. Remove leftover files only when their ownership and purpose
   have been established.
7. Verify administrative access and retry only after resolving
   all outstanding conflicts.

Never terminate unrelated processes or remove active deployment
state to force a new run.

## 5. Manual SSH agent cleanup

Normal AccessBroker cleanup preserves existing SSH agent
identities and removes certificates added by the deployment.

Abrupt client termination may prevent this cleanup.

On the administrative workstation, inspect the active SSH agent:

```bash
ssh-add -L
```

Compare the listed public identities with the known identities
and issued certificates associated with the interrupted run.

If a specific loaded certificate is confirmed to belong exclusively
to the interrupted deployment, remove it using its verified public
certificate file:

```bash
ssh-add -d "/path/to/verified-certificate.pub"
```

The path must refer to the exact certificate intended for removal.

Do not remove ordinary private-key identities or certificates
belonging to another process.

Do not use `ssh-add -D`, as this removes all identities from
the active SSH agent.

Removal from the SSH agent does not revoke an issued certificate.
Certificate expiration and existing SSH sessions must be considered
separately.

## 6. Recovery guarantees and validation scope

AccessBroker has been validated through controlled successful
deployment and rollback scenarios on Ubuntu and AlmaLinux.

The manual procedures in this document are based on the implemented
helper interface, transaction structure and recovery mechanisms.

They do not represent a guarantee of automatic recovery from all
possible client crashes, infrastructure outages or administrator
errors.

## 7. Related documentation

- [README](../README.md)
- [Architecture](Architecture.md)
- [Real deployment evidence](evidence/Real-Deployment-Tests.md)
- [Integration and scale test evidence](evidence/Phase9-Integration-Scale-Tests.md)