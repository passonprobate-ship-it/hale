# Security

Hale runs as root and changes the system, so security reports matter a lot.

**Please do not open a public issue for a vulnerability.** Use GitHub's private reporting instead:
the repository's **Security** tab, then **Report a vulnerability**. You will get an answer within a few days.

What counts: anything that lets someone other than root make Hale run code, install something, skip a
signature check, read a secret from `/etc/hale/`, or get a kin member to act on another member's say-so.

Releases are signed (RSA-4096, SHA-256). The public keys are in `data/release-keys/`. A server installs a
release only if its manifest is signed by one of them, and the tarball matches the manifest's sha256 and size.
