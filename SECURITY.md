# Security policy

## Reporting a vulnerability

Please do not report vulnerabilities in a public issue. Use the repository's private security advisory process and include:

- Lacuna version and operating system;
- the command used and a minimal synthetic or safely redacted bundle that reproduces the issue;
- the security impact and any conditions needed to reproduce it.

Allow up to 90 days for investigation and coordinated disclosure. No bug bounty is implied.

## Safe handling

Lacuna is designed to analyze untrusted bundles with bounded parsers and report escaping. Parser vulnerabilities remain possible. For hostile inputs, use an isolated environment without access to sensitive mounts or networks. The analyzer does not contact a network. Reports can contain hostnames, usernames, SIDs, paths, and evidence excerpts; handle them as sensitive case material.

Hash verification checks files against the supplied manifest; it does not authenticate the bundle. Lacuna makes no legal admissibility claim.

## Supported release

The 1.0.0 release candidate is supported only for the environment cells
documented by the V09 compatibility matrix. Other operating-system builds,
Python versions, privilege levels, locale/UI combinations, and packaging modes
must be treated as unverified.
