# Release signing

`SHA256SUMS` lists the digest of every release file. `SHA256SUMS.sig` is its ECDSA P-256 signature.
`drlink system update product` on a Server downloads both and runs the new version only when one of the
keys in the **installed** `release-keys.pem` made the signature and the bundle has the listed digest. A
missing, foreign or damaged signature stops the update before anything changes. Agents take their software
from their paired Server over its pinned certificate, so they run what that Server verified.

A version without a key in `lib/release-keys.pem` cannot check a signature. It says `Release signature : not
checked` and relies on TLS and `SHA256SUMS`, as all versions before this one did.

## Keys

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out release-key.pem   # stays with the owner
openssl pkey -in release-key.pem -pubout >> lib/release-keys.pem                      # part of the product
scripts/sign-release.sh release-key.pem                                               # after SHA256SUMS is final
```

- Two keys may be listed. To replace a key, release a version that lists the new one next to the old one and is
  signed with the old one; sign with the new one from the next release on, then remove the old one.
- A lost key: Servers cannot update by download until an administrator installs a version with the new key by
  `drlink system update product --source DIR`. Keep the second listed key somewhere else.
- A stolen key: remove it the same way at once. An older signed release cannot be replayed as an update, because a
  version older than the installed one is refused.
