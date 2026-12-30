# Running nv-stx safely

Start with the [portable checks](docs/verification.md). They exercise a small set of local libraries. The full repository also contains services that can open network listeners, change system configuration, access devices and manage storage. Keep experiments on disposable data in an isolated environment.

## Test identities and fixtures

The verification policies, public verification keys and signed samples in [packaging/trust](packaging/trust/) exist to test the recorded formats. Do not install them as a new deployment's trust policy. Generate independent credentials and trust roots for any isolated deployment. Test vectors, intentionally malformed input and example session strings are deterministic test data. Never use those values as credentials.

Keep tokens, environment overrides, credentials and service state outside the checkout. Treat scripts for installing units, provisioning storage, creating identities and collecting device evidence as privileged operator tools. Read them before use and substitute isolated infrastructure for every example target.

## Reporting a concern

Security fixes target the current main branch. Use **Security → Report a vulnerability** when available. Otherwise contact Rob Linton privately or request a private channel without posting details. Include the affected revision, component and a minimal description using synthetic data. Keep private keys, live tokens, customer data, machine inventories and unpublished logs out of public issues.
