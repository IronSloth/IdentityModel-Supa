# Algorithm Support

This page lists what version 1.0.0 of `ValhallaTech.Security.IdentityModel` does with each algorithm, on Windows and on Linux. Every entry names the tests behind it. A release is published only when each of these tests passed on that system.

## Systems

The tests run on Windows Server 2025 and on Ubuntu 26.04, with .NET 11.0.1. Both systems support `ML-DSA-65` and `ML-DSA-87`, so the tests make and check real signatures of both there.

On a system without `ML-DSA`, making such a key or token gives a clear error, and such tokens are refused. `MLDsa.IsSupported` in `System.Security.Cryptography` says whether a system supports it. The other algorithms do not depend on this. Other systems, such as macOS, are not tested.

## Which algorithms need a choice

- `ES384` and the pair `ECDH-ES+A256KW` with `A256GCM` need none.
- `ES512` needs `AllowES512`.
- `ML-DSA-65` and `ML-DSA-87` need `AllowMLDsa`.
- `RS256` and `PS256` count only for tokens of an outside provider that the app names in `OutsideProviders`, with RSA keys of 3072 bits or more. The library never signs with them.

The [readme of the package](https://github.com/IronSloth/IdentityModel-Supa/blob/master/src/ValhallaTech.Security.IdentityModel/README.md#named-choices) shows how to make each choice.

## Algorithms of a DPoP proof

A DPoP proof may use `ES384`. It may use `ES512` when the API sets `AllowES512`. It may never use `ML-DSA`, even when the API sets `AllowMLDsa` for its tokens. These tests show it:

- `AC-39: accepts the good request`
- `AC-39: accepts ES512 when the API made that choice`
- `AC-41 T-16: refuses alg ES512 without that choice`
- `AC-41 T-16: refuses alg ML-DSA-65 also when the API made that choice`

## Support by algorithm, operation and system

"Sign" is making a signature, and "check" is checking one. An entry with "no" names a test that shows the refusal: the library takes no key for that use. `ECDH-ES+A256KW` wraps the content key and `A256GCM` encrypts the content, so they always work as a pair.

Some of the tests behind a "no" do not use the name of the algorithm. They use a key of the same kind, because its kind and its use already decide the refusal:

- `ES384` and `ES512`, encrypt and decrypt: a P-384 key that is marked for signing, and a key that names the curve P-521.
- `RS256` and `PS256`, encrypt and decrypt: an RSA key for encryption, and a token whose key is wrapped with `RSA-OAEP-256`.
- `ECDH-ES+A256KW`, sign and check: a P-384 key that is marked for encryption.
- `A256GCM`, sign and check: a symmetric key.

| Algorithm | Operation | System | Supported | Tests |
| --- | --- | --- | --- | --- |
| `ES384` | sign | windows | yes | `AC-1: makes and accepts ES384 without naming it (direct use)`<br>`AC-28 the library makes and panva checks: ES384` |
| `ES384` | sign | linux | yes | `AC-1: makes and accepts ES384 without naming it (direct use)`<br>`AC-28 the library makes and panva checks: ES384` |
| `ES384` | check | windows | yes | `AC-1: makes and accepts ES384 without naming it (API)`<br>`AC-28 panva makes and the library checks: ES384` |
| `ES384` | check | linux | yes | `AC-1: makes and accepts ES384 without naming it (API)`<br>`AC-28 panva makes and the library checks: ES384` |
| `ES384` | encrypt | windows | no | `EncryptionKey: refuses a JSON Web Key [with use sig]` |
| `ES384` | encrypt | linux | no | `EncryptionKey: refuses a JSON Web Key [with use sig]` |
| `ES384` | decrypt | windows | no | `DecryptionKey: refuses a JSON Web Key [with use sig]` |
| `ES384` | decrypt | linux | no | `DecryptionKey: refuses a JSON Web Key [with use sig]` |
| `ES512` | sign | windows | yes | `AC-1: makes and accepts ES512 (direct use)`<br>`AC-28 the library makes and panva checks: ES512` |
| `ES512` | sign | linux | yes | `AC-1: makes and accepts ES512 (direct use)`<br>`AC-28 the library makes and panva checks: ES512` |
| `ES512` | check | windows | yes | `AC-1: makes and accepts ES512 (API)`<br>`AC-28 panva makes and the library checks: ES512` |
| `ES512` | check | linux | yes | `AC-1: makes and accepts ES512 (API)`<br>`AC-28 panva makes and the library checks: ES512` |
| `ES512` | encrypt | windows | no | `AC-4: refuses [a P-521 recipient key]` |
| `ES512` | encrypt | linux | no | `AC-4: refuses [a P-521 recipient key]` |
| `ES512` | decrypt | windows | no | `Encryption keys: refuse a JSON Web Key with [another crv]` |
| `ES512` | decrypt | linux | no | `Encryption keys: refuse a JSON Web Key with [another crv]` |
| `ML-DSA-65` | sign | windows | yes | `AC-1: makes and accepts ML-DSA-65 (direct use)`<br>`AC-28 the library makes and panva checks: ML-DSA-65` |
| `ML-DSA-65` | sign | linux | yes | `AC-1: makes and accepts ML-DSA-65 (direct use)`<br>`AC-28 the library makes and panva checks: ML-DSA-65` |
| `ML-DSA-65` | check | windows | yes | `AC-1: makes and accepts ML-DSA-65 (API)`<br>`AC-28 panva makes and the library checks: ML-DSA-65` |
| `ML-DSA-65` | check | linux | yes | `AC-1: makes and accepts ML-DSA-65 (API)`<br>`AC-28 panva makes and the library checks: ML-DSA-65` |
| `ML-DSA-65` | encrypt | windows | no | `Encryption keys: refuse an ML-DSA-65 key` |
| `ML-DSA-65` | encrypt | linux | no | `Encryption keys: refuse an ML-DSA-65 key` |
| `ML-DSA-65` | decrypt | windows | no | `Decryption keys: refuse an ML-DSA-65 key` |
| `ML-DSA-65` | decrypt | linux | no | `Decryption keys: refuse an ML-DSA-65 key` |
| `ML-DSA-87` | sign | windows | yes | `AC-1: makes and accepts ML-DSA-87 (direct use)`<br>`AC-28 the library makes and panva checks: ML-DSA-87` |
| `ML-DSA-87` | sign | linux | yes | `AC-1: makes and accepts ML-DSA-87 (direct use)`<br>`AC-28 the library makes and panva checks: ML-DSA-87` |
| `ML-DSA-87` | check | windows | yes | `AC-1: makes and accepts ML-DSA-87 (API)`<br>`AC-28 panva makes and the library checks: ML-DSA-87` |
| `ML-DSA-87` | check | linux | yes | `AC-1: makes and accepts ML-DSA-87 (API)`<br>`AC-28 panva makes and the library checks: ML-DSA-87` |
| `ML-DSA-87` | encrypt | windows | no | `Encryption keys: refuse an ML-DSA-87 key` |
| `ML-DSA-87` | encrypt | linux | no | `Encryption keys: refuse an ML-DSA-87 key` |
| `ML-DSA-87` | decrypt | windows | no | `Decryption keys: refuse an ML-DSA-87 key` |
| `ML-DSA-87` | decrypt | linux | no | `Decryption keys: refuse an ML-DSA-87 key` |
| `RS256` | sign | windows | no | `AC-4: refuses [RS256]` |
| `RS256` | sign | linux | no | `AC-4: refuses [RS256]` |
| `RS256` | check | windows | yes | `AC-29: accepts RS256 with 3072 bits when RS256 is named (direct use)`<br>`AC-29: accepts RS256 with 3072 bits when RS256 is named (API)` |
| `RS256` | check | linux | yes | `AC-29: accepts RS256 with 3072 bits when RS256 is named (direct use)`<br>`AC-29: accepts RS256 with 3072 bits when RS256 is named (API)` |
| `RS256` | encrypt | windows | no | `AC-4: refuses to encrypt with [RSA-OAEP-256]` |
| `RS256` | encrypt | linux | no | `AC-4: refuses to encrypt with [RSA-OAEP-256]` |
| `RS256` | decrypt | windows | no | `AC-24 T-13 refuses alg: RSA-OAEP-256 (direct use)` |
| `RS256` | decrypt | linux | no | `AC-24 T-13 refuses alg: RSA-OAEP-256 (direct use)` |
| `PS256` | sign | windows | no | `AC-4: refuses [PS256]` |
| `PS256` | sign | linux | no | `AC-4: refuses [PS256]` |
| `PS256` | check | windows | yes | `AC-29: accepts PS256 with 3072 bits when PS256 is named (direct use)`<br>`AC-29: accepts PS256 with 3072 bits when PS256 is named (API)` |
| `PS256` | check | linux | yes | `AC-29: accepts PS256 with 3072 bits when PS256 is named (direct use)`<br>`AC-29: accepts PS256 with 3072 bits when PS256 is named (API)` |
| `PS256` | encrypt | windows | no | `AC-4: refuses to encrypt with [RSA-OAEP-256]` |
| `PS256` | encrypt | linux | no | `AC-4: refuses to encrypt with [RSA-OAEP-256]` |
| `PS256` | decrypt | windows | no | `AC-24 T-13 refuses alg: RSA-OAEP-256 (direct use)` |
| `PS256` | decrypt | linux | no | `AC-24 T-13 refuses alg: RSA-OAEP-256 (direct use)` |
| `ECDH-ES+A256KW` | sign | windows | no | `AC-4: refuses [FromJsonWebKey with a key for encryption]` |
| `ECDH-ES+A256KW` | sign | linux | no | `AC-4: refuses [FromJsonWebKey with a key for encryption]` |
| `ECDH-ES+A256KW` | check | windows | no | `AC-6 T-2: refuses ES384 from a P-384 key published for encryption (direct use)` |
| `ECDH-ES+A256KW` | check | linux | no | `AC-6 T-2: refuses ES384 from a P-384 key published for encryption (direct use)` |
| `ECDH-ES+A256KW` | encrypt | windows | yes | `AC-18: makes the house form and it is accepted [direct use]`<br>`AC-28 the library makes and panva checks: ES384 then ECDH-ES+A256KW and A256GCM` |
| `ECDH-ES+A256KW` | encrypt | linux | yes | `AC-18: makes the house form and it is accepted [direct use]`<br>`AC-28 the library makes and panva checks: ES384 then ECDH-ES+A256KW and A256GCM` |
| `ECDH-ES+A256KW` | decrypt | windows | yes | `AC-18: makes the house form and it is accepted [API]`<br>`AC-28 panva makes and the library checks: ES384 then ECDH-ES+A256KW and A256GCM` |
| `ECDH-ES+A256KW` | decrypt | linux | yes | `AC-18: makes the house form and it is accepted [API]`<br>`AC-28 panva makes and the library checks: ES384 then ECDH-ES+A256KW and A256GCM` |
| `A256GCM` | sign | windows | no | `AC-26 T-7: refuses a key of kty oct` |
| `A256GCM` | sign | linux | no | `AC-26 T-7: refuses a key of kty oct` |
| `A256GCM` | check | windows | no | `JwkReader: refuses from the app [a symmetric key]` |
| `A256GCM` | check | linux | no | `JwkReader: refuses from the app [a symmetric key]` |
| `A256GCM` | encrypt | windows | yes | `AC-18: makes the house form and it is accepted [direct use]`<br>`AC-28 the library makes and panva checks: ES384 then ECDH-ES+A256KW and A256GCM` |
| `A256GCM` | encrypt | linux | yes | `AC-18: makes the house form and it is accepted [direct use]`<br>`AC-28 the library makes and panva checks: ES384 then ECDH-ES+A256KW and A256GCM` |
| `A256GCM` | decrypt | windows | yes | `AC-18: makes the house form and it is accepted [API]`<br>`AC-28 panva makes and the library checks: ES384 then ECDH-ES+A256KW and A256GCM` |
| `A256GCM` | decrypt | linux | yes | `AC-18: makes the house form and it is accepted [API]`<br>`AC-28 panva makes and the library checks: ES384 then ECDH-ES+A256KW and A256GCM` |
