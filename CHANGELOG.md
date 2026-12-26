# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Each package holds an SBOM, a list of what it contains and needs: `sbom.cdx.json` at the root of the package, in CycloneDX JSON format. It lists the packages that the package brings in, direct and indirect, with the versions that NuGet resolved when we built it.

### Changed

- The packages are now also on nuget.org, starting with 1.0.0, so installing them needs no login.

## [1.0.0] - 2026-12-25

The first release under the ValhallaTech name. It starts from `ScottBrady.IdentityModel` 4.1.0 and `ScottBrady.IdentityModel.AspNetCore` 2.2.0. The entries below say what differs from those two packages.

### Added

- Signed tokens: `TokenCreator` makes them, and `TokenValidator` checks them, with `ES384` by default.
- Named choices for `ES512`, `ML-DSA-65` and `ML-DSA-87`, for an outside provider with `RS256` or `PS256`, for another token type, and for the export of a private key.
- Encrypted tokens with `ECDH-ES+A256KW` and `A256GCM`, always with a signed token inside.
- Signing with a key that stays in OpenBao: `OpenBaoSigningKey`.
- One step that protects an ASP.NET Core API: `AddHouseTokenAuthentication`.
- DPoP (RFC 9449) for that API, with a record of used proofs in memory or shared by all copies.
- One step that turns on the password rules and checks their settings when the app starts: `AddExtendedPasswordRules`.
- `ExtendedIdentityErrorDescriber`, to replace or translate the messages of the password rules.
- [A list of the supported algorithms](docs/algorithm-support.md), with the tests behind each entry.

### Changed

- **BREAKING:** The packages have new IDs, `ValhallaTech.Security.IdentityModel` and `ValhallaTech.Security.IdentityModel.AspNetCore`. The assemblies and namespaces have the same new names. Replace `ScottBrady.IdentityModel` with `ValhallaTech.Security.IdentityModel` in your project files and `using` lines.
- **BREAKING:** The packages are for .NET 11 only. .NET 11.0.1 is the minimum.
- **BREAKING:** The library makes and accepts tokens with only the house algorithms: `ES384`, `ES512`, `ML-DSA-65`, `ML-DSA-87`, and `ECDH-ES+A256KW` with `A256GCM`. All except `ES384` and the encryption pair need a named choice. `RS256` and `PS256` count only for an outside provider that the app names.
- **BREAKING:** Keys are published with public material only. The private part comes out of one member alone, `ExportPrivateJwkAsync`.
- **BREAKING:** Invalid password settings are now an error that names the setting. A `MaxLength` or `MaxConsecutiveChars` of 0 or less is invalid, and so is a `MaxLength` below `RequiredLength`. Use null for no limit.
- **BREAKING:** The password messages have new wording. Their codes, `PasswordTooLong` and `TooManyConsecutiveCharacters`, are the same.
- **BREAKING:** Passwords made only of spaces, and empty ones, now give a result. `HasConsecutiveCharacters` threw an exception for them before.
- **BREAKING:** A null argument that is not allowed gives an `ArgumentNullException` at once, in every public constructor and method. A null password counts as an empty one in `ExtendedPasswordValidator.ValidateAsync`.

### Removed

- **BREAKING:** EdDSA, with its keys for Ed25519 and Ed448, the key conversion in `ExtendedJsonWebKeyConverter`, and the crypto provider `ExtendedCryptoProvider`. Sign with `ES384` instead.
- **BREAKING:** The `Base16` and `Base62` encoders, and the byte array and stream helpers. For Base16, use `Convert.ToHexString` and `Convert.FromHexString` in .NET.
- The sample app. The readme of each package has tested examples instead.

### Fixed

- The form tag `<newpassword>` renders as a password field from the start.

[Unreleased]: https://github.com/IronSloth/IdentityModel-Supa/compare/1.0.0...master
[1.0.0]: https://github.com/IronSloth/IdentityModel-Supa/releases/tag/1.0.0
