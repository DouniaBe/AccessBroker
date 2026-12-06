# AccessBroker

## Overview

AccessBroker is a PowerShell-based infrastructure automation tool designed to manage temporary SSH access to Linux servers using short-lived SSH certificates.

The project aims to reduce the security risks and administrative overhead associated with permanent SSH keys.

## Planned features

- SSH Certificate Authority management.
- Short-lived SSH certificate generation.
- Role-based access policies.
- Certificate registration and status tracking.
- CSV-based server inventory.
- Secure SSH configuration deployment.
- Configuration validation, backups and rollback.
- Certificate-based login verification.
- Parallel deployment with configurable throttling.
- Logging and deployment reporting.
- Automated testing with Pester.

## Technologies

- PowerShell 7
- OpenSSH
- Ubuntu
- AlmaLinux
- Pester
- Git and GitHub

## Project structure

| Directory | Purpose |
|---|---|
| `src/` | PowerShell module and source code |
| `config/` | Example policies and server inventories |
| `tests/` | Automated Pester tests |
| `docs/` | Technical documentation |
| `examples/` | Usage examples |
| `evidence/` | Sanitized testing and validation evidence |

## Project status

Currently under development.

