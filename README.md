# IdentityModel-Supa

Makes and checks signed and encrypted tokens in .NET, with DPoP and password rules for ASP.NET Core.

This repository holds two NuGet packages. They always have the same version, and you update them together.

| Package | What it does |
| --- | --- |
| [`ValhallaTech.Security.IdentityModel`](src/ValhallaTech.Security.IdentityModel/README.md) | Makes and checks tokens in any .NET app. Signs with a local key or with a key in OpenBao. |
| [`ValhallaTech.Security.IdentityModel.AspNetCore`](src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md) | Protects an API in one step, checks DPoP proofs, and adds password rules to ASP.NET Core Identity. |

## Table of Contents

- [Security](#security)
- [Background](#background)
  - [Credits](#credits)
- [Install](#install)
  - [Dependencies](#dependencies)
  - [Set up the feed](#set-up-the-feed)
  - [Add the packages](#add-the-packages)
- [Usage](#usage)
- [Contributing](#contributing)
- [License](#license)

## Security

Report a vulnerability in private, as [SECURITY.md](SECURITY.md) says. Do not open a public issue for it.

## Background

The library accepts a short, fixed list of algorithms, the house algorithms. The secure settings are the default, and no setting turns off the check of the signature, algorithm, issuer, audience, type or lifetime.

- **Signing:** `ES384`. An app can also choose `ES512`, `ML-DSA-65` and `ML-DSA-87`, by name.
- **Encryption:** `ECDH-ES+A256KW` with `A256GCM`, always around a signed token.
- **Tokens of an outside provider:** `RS256` or `PS256`, for checking only, with RSA keys of 3072 bits or more.

[Algorithm support](docs/algorithm-support.md) lists each algorithm on Windows and on Linux, with the tests behind it. The [changelog](CHANGELOG.md) lists every breaking change.

### Credits

This repository is a fork of [IdentityModel](https://github.com/scottbrady91/IdentityModel) by Scott Brady. Thank you, Scott, and thanks to everyone who contributed to it. We kept his password rules and the `<newpassword>` form tag, and we built on them. Here is what we added:

- Signed and encrypted tokens with a short, fixed list of algorithms, and signing with a key kept in OpenBao.
- One-step protection for an API, DPoP, and .NET 11.
- A check of the password settings when the app starts, and messages that you can replace or translate.

Some original features are gone, so check the [changelog](CHANGELOG.md). Questions about this library belong in [our issues](https://github.com/IronSloth/IdentityModel-Supa/issues).

## Install

### Dependencies

- .NET 11.0.1 is the minimum. Any later 11.0 version works too.
- `ML-DSA` also needs an operating system that supports it. `MLDsa.IsSupported` in `System.Security.Cryptography` says whether yours does.

### Set up the feed

The packages are on the GitHub Packages feed of IronSloth. GitHub asks for a login on this feed, even to read.

1. Make a GitHub personal access token (classic) with the one scope `read:packages`.
2. Put it in the environment variable `GITHUB_PACKAGES_TOKEN`. Never write the token itself in a file of your repository.
3. Save this as `nuget.config` beside your solution, with your GitHub user name in `Username`:

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="ironsloth" value="https://nuget.pkg.github.com/IronSloth/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="nuget.org">
      <package pattern="*" />
    </packageSource>
    <packageSource key="ironsloth">
      <package pattern="ValhallaTech.*" />
    </packageSource>
  </packageSourceMapping>
  <packageSourceCredentials>
    <ironsloth>
      <add key="Username" value="YOUR-GITHUB-USER" />
      <add key="ClearTextPassword" value="%GITHUB_PACKAGES_TOKEN%" />
    </ironsloth>
  </packageSourceCredentials>
</configuration>
```

Keep the `packageSourceMapping` part. With it, NuGet takes packages named `ValhallaTech.*` from this feed only.

### Add the packages

An API needs only the second package, which brings the first one with it.

```shell
dotnet add package ValhallaTech.Security.IdentityModel
dotnet add package ValhallaTech.Security.IdentityModel.AspNetCore
```

From the version after 1.0.0 on, each package holds `sbom.cdx.json`, an SBOM (a list of what a package contains and needs) in CycloneDX JSON format. It lists the packages and versions that NuGet resolved when we built the package. Your app can get newer versions, because NuGet picks versions for the whole app.

## Usage

This is a whole API that accepts tokens of one issuer.

<!-- example: api-setup -->
```csharp
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using ValhallaTech.Security.IdentityModel.AspNetCore;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
builder.Services.AddHouseTokenAuthentication(options =>
{
    options.Issuer = builder.Configuration["Tokens:Issuer"];
    options.Audience = builder.Configuration["Tokens:Audience"];
});

// Every endpoint needs a good token, unless it says AllowAnonymous().
builder.Services.AddAuthorizationBuilder()
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

WebApplication app = builder.Build();
app.MapGet("/me", (ClaimsPrincipal user) => user.FindFirst("sub")?.Value).RequireAuthorization();
await app.RunAsync();
```

Each package has its own readme with an example for every feature:

| You want to | Read |
| --- | --- |
| Build an app that makes tokens and an API that accepts them | [Getting started](docs/getting-started.md) |
| Make a token, or check one without ASP.NET Core | [Make and check a token](src/ValhallaTech.Security.IdentityModel/README.md#make-and-check-a-token) |
| Allow `ES512`, `ML-DSA`, an RSA provider or another token type | [Named choices](src/ValhallaTech.Security.IdentityModel/README.md#named-choices) |
| Encrypt tokens | [Encrypted tokens](src/ValhallaTech.Security.IdentityModel/README.md#encrypted-tokens) |
| Keep the signing key in OpenBao | [Sign with a key in OpenBao](src/ValhallaTech.Security.IdentityModel/README.md#sign-with-a-key-in-openbao) |
| Protect an API | [Protect an API](src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#protect-an-api) |
| Bind tokens to the caller's key | [Require DPoP](src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#require-dpop) |
| Limit the length and the repeats of passwords | [Password rules](src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md#password-rules) |
| Find out why a token was refused | [Why was my token refused?](docs/refused-tokens.md) |

## Contributing

Pull requests are accepted. Open them as drafts against `master`, and follow the [ValhallaTech contributing guide](https://github.com/ValhallaTech/.github/blob/main/CONTRIBUTING.md) and its [code of conduct](https://github.com/ValhallaTech/.github/blob/main/CODE_OF_CONDUCT.md). Report bugs and ask for features in the [issues](https://github.com/IronSloth/IdentityModel-Supa/issues).

To build and test, install the .NET SDK that `global.json` names and the Node version in `test/interop/.node-version`. The tests download OpenBao and check its hash.

```shell
dotnet build -c Release
dotnet test -c Release
```

Every C# block in the readmes is a copy of code that the tests run, so change both together.

## License

[Apache License 2.0](LICENSE) (`Apache-2.0`), Copyright 2026 (c) ValhallaTech. Portions Copyright 2022 (c) Scott Brady.
