# Security policy

tahsilat moves money, so security reports get priority.

**Please do not open a public issue for a vulnerability.** Report it privately through
[GitHub Security Advisories](https://github.com/YusufSizmaz/tahsilat/security/advisories/new).
You should hear back within 72 hours.

Especially in scope:

- a way to get a payment marked `approved` without the provider approving it (forged or replayed callbacks, signature bypass)
- double capture or double refund
- card data reaching logs, payment records, webhooks or any response
- any hash or signature that differs from the provider's own implementation

Supported versions: the latest release.
