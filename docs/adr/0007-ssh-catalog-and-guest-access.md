# 0007. Personal SSH catalogs and temporary guest access

## Context

The tunnel registry represents current connections. An SSH alias should survive a
disconnect and may point to a machine reached directly on a local network.
Devices need independently revocable credentials for a shared catalog.

## Decision

Store structured host records in SQLite and select a single catalog from the
authenticated HTTP MCP caller's scopes. Separate read, write and invitation
permissions. Render an OpenSSH include file from validated fields. Devices
control when to apply it and keep their own keys and known hosts.

Require an explicit delegation for each owner token ID and tunnel before MCP
can issue a guest invitation. Reuse single-use join codes and the existing
SSH gateway. The guest exchanges the code in a browser and authenticates to
the target separately. The local administrator CLI can issue a guest token
directly. Both paths bind access to the owner ID and tunnel name.

## Consequences

The server can read catalog metadata. Catalog editors can redirect future
connections, so review local changes and verify host keys. Anyone holding an
unused invitation can claim it. Treat the link as sensitive. Renaming an
alias or deleting it does not revoke grants. Revoke before reusing a tunnel
for a different destination. No tunnel wire protocol change is required.
