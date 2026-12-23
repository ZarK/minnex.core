# Privacy

## Local-First Libraries and Contracts

`minnex.core` provides shared contracts, JSON Schemas, OpenAPI specifications, and TypeScript packages for local-first Minnex applications. The packages store data only in local user folders and do not include analytics, telemetry, or tracking.

## Explicit Opt-In Network Features

Packages in this repository make network requests only when an application enables an explicit user-initiated action:

- **Pack downloads (`@tjalve/minnex-packs`):** Downloads SHA-256-verified model or data packs only when the user chooses to install a pack.
- **Desktop update checks (`@tjalve/minnex-desktop`):** Optional update checks on public releases that the user can disable in the application menu or settings.
