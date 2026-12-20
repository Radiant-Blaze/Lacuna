# Release security and verification

**Policy status:** proposal awaiting maintainer approval. No signing identity or
production certificate is currently configured.

## Current distribution

The committed Windows distribution is unsigned. Its SHA-256 manifest detects
changes only when the expected checksum is obtained through a trusted channel;
it does not authenticate Lacuna or its publisher. The release manifest records
version, platform, build environment, source revision, source-tree state,
dependency inventory, build-input hashes, and distribution file hashes. These
fields are provenance claims, not a digital signature or proof that a binary
was built from those inputs.

## Security properties

- **Integrity:** SHA-256 detects accidental or malicious artifact changes when
  the expected digest itself is trusted.
- **Authenticity:** Authenticode can bind a signature to a publisher identity
  trusted by Windows. Lacuna has no configured signing identity today.
- **Source provenance:** A recorded source commit and dirty-file inventory
  describe build inputs. They do not independently prove how a binary was
  built.
- **Reproducibility:** Matching outputs from independent builds can support
  source-to-artifact verification. Two current-source builds matched on the
  same Windows runner; cross-environment reproducibility is not established.

## Proposed signing workflow

For a future approved public release, sign the final `Lacuna.exe` with
Microsoft SignTool using SHA-256 file digests and an RFC 3161 timestamp. The
release pipeline should then verify the signature and publisher certificate
before producing the ZIP and final SHA-256 manifest. SignTool documents `/fd
SHA256`, `/tr` with `/td SHA256`, and policy verification with `/pa`:
[SignTool](https://learn.microsoft.com/en-us/windows/desktop/seccrypto/signtool),
[Authenticode timestamping](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures),
and [signature verification](https://learn.microsoft.com/en-us/windows/win32/seccrypto/using-signtool-to-verify-a-file-signature).

Illustrative commands (replace placeholders only after approval and certificate
provisioning):

```powershell
signtool sign /fd SHA256 /tr <RFC3161-timestamp-service> /td SHA256 /sha1 <certificate-thumbprint> Lacuna.exe
signtool verify /pa /v Lacuna.exe
Get-FileHash .\Lacuna.exe -Algorithm SHA256
```

The certificate must identify the approved publisher and be valid for code
signing. Keep private keys in an organizational hardware-backed or managed
signing service where feasible. Do not place a private key, exportable PFX, or
password in the repository, release ZIP, build logs, or ordinary CI variables.
CI should use short-lived authorization to a protected signing service, require
reviewed release inputs, and restrict signing to protected release workflows.
Timestamping allows signature validity to be evaluated after the signing
certificate expires; timestamp-service availability and trust must be checked
at signing time.

Unsigned local and development builds should remain clearly labeled and should
not be described as official releases. Checksums should always be published
alongside the artifact. A future signed release should publish the signed
executable, checksum file, source revision, clean/dirty status, dependency and
build-input inventory, exact build command, tool versions, and verification
instructions together.

## Maintainer decision

This document is a proposal only. Maintainer approval is required before
selecting a certificate provider, publisher identity, timestamp service,
signing infrastructure, or policy for replacing the current unsigned reference
release. No credentials were created and no artifact was signed.
