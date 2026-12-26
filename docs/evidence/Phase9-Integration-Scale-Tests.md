# Phase 9 - Integration and scale validation

Date: 2026-12-26

## Environment

- Local PowerShell 7 and Pester 6.3.0.
- Real targets: Ubuntu and AlmaLinux.
- Simulated targets: 50 and 100 synthetic inventory records.
- Simulated transport delay: 25 milliseconds.

## Scale performance

The integration suite passed twice. The table contains the
second measurement, after static analysis corrections.

| Targets | Throttle | Peak concurrency | Duration (s) | Succeeded |
|---:|---:|---:|---:|---:|
| 50 | 1 | 1 | 17.36 | 50 |
| 50 | 5 | 5 | 3.72 | 50 |
| 50 | 10 | 10 | 2.04 | 50 |
| 50 | 20 | 20 | 1.45 | 50 |
| 100 | 1 | 1 | 34.61 | 100 |
| 100 | 5 | 5 | 7.11 | 100 |
| 100 | 10 | 10 | 3.77 | 100 |
| 100 | 20 | 20 | 2.22 | 100 |

## Mixed failures

| Targets | Throttle | Succeeded | Rolled back | Invalid records | Duration (s) |
|---:|---:|---:|---:|---:|---:|
| 50 | 5 | 44 | 5 | 1 | 3.62 |
| 100 | 5 | 89 | 10 | 1 | 7.14 |

All 750 inventory records produced their expected outcomes.
Inventory ordering, bounded concurrency, result correlation and
centralized logging were verified by the integration tests.

## Real security validation

| Check | Ubuntu | AlmaLinux |
|---|---|---|
| Correct host key verified | Passed | Passed |
| Incorrect host key rejected | Passed | Passed |
| Expired certificate offered and rejected | Passed | Passed |
| Original known_hosts unchanged | Passed | Passed |

Incorrect host key rejection was verified through the real
AccessBroker transport. Expired certificate rejection was verified
through OpenSSH diagnostics using previously issued certificates.
The exact server-side rejection reason was not independently
verified in server logs.

Real parallel deployment and controlled recovery were validated
previously in phase 8 (pull request #11).

## Reproduction

Run from the project root:

    Invoke-Pester -Path tests/Integration -Output Detailed

## Limitations

Performance measurements represent simulated transport.
They do not establish equivalent performance on 100 real servers.
ThrottleLimit remains configurable, with a default of 5.

No private addresses, credentials or private runtime files are
included in this evidence.
