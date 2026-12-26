# ValhallaTech.Security.IdentityModel

Makes and checks signed and encrypted JSON Web Tokens with a short, fixed list of algorithms.

## Table of Contents

- [Background](#background)
- [Install](#install)
- [Usage](#usage)
  - [Make and check a token](#make-and-check-a-token)
  - [Keys of an issuer](#keys-of-an-issuer)
  - [Named choices](#named-choices)
  - [Encrypted tokens](#encrypted-tokens)
  - [Sign with a key in OpenBao](#sign-with-a-key-in-openbao)
- [API](#api)
- [Contributing](#contributing)
- [License](#license)

## Background

New tokens are signed with `ES384`, last 10 minutes and have the type `at+jwt`, unless you say otherwise. Every check covers the signature, algorithm, issuer, audience, type and lifetime, with 60 seconds of clock difference allowed. No setting turns one of these checks off.

Anything outside these rules is a [named choice](#named-choices): one clearly named member, off by default.

[Algorithm support](https://github.com/IronSloth/IdentityModel-Supa/blob/master/docs/algorithm-support.md) lists each algorithm on Windows and on Linux, with the tests behind it.

To protect an ASP.NET Core API, use [`ValhallaTech.Security.IdentityModel.AspNetCore`](https://github.com/IronSloth/IdentityModel-Supa/blob/master/src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md). It builds on this package.

## Install

.NET 11.0.1 is the minimum. First [set up the feed](https://github.com/IronSloth/IdentityModel-Supa/blob/master/README.md#set-up-the-feed), once for each solution. Then add the package:

```shell
dotnet add package ValhallaTech.Security.IdentityModel
```

## Usage

The examples assume a project with implicit usings.

### Make and check a token

This program makes a token as the issuer does, and checks it as an API does.

<!-- example: direct-use -->
```csharp
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel;

// The issuer signs with ES384. This key lasts only as long as the program. A real issuer keeps its key.
using var signingKey = SigningKey.Generate();
var creator = new TokenCreator(new TokenCreatorOptions
{
    Issuer = "https://login.example.com",
    SigningKey = signingKey,
});

string token = await creator.CreateSignedAsync(new TokenDescription
{
    Audience = "https://orders.example.com",
    Subject = "user-1",
    Claims = { ["client_id"] = "web-shop", ["jti"] = Guid.NewGuid().ToString() },
});

// The API gets only the public part of the key.
string publicKey = await signingKey.ExportPublicJwkAsync();
var validator = new TokenValidator(new TokenValidatorOptions
{
    Issuer = "https://login.example.com",
    Audience = "https://orders.example.com",
    IssuerKeys = { new JsonWebKey(publicKey) },
});

// A refused token gives no identity, and Error says why.
TokenCheckResult result = await validator.CheckAsync(token);
Console.WriteLine(result.IsValid
    ? $"Signed in: {result.Identity?.FindFirst("sub")?.Value}"
    : $"Refused: {result.Error}");
```

- **Keep one `TokenValidator` for the life of the app.** It holds the issuer's keys. Threads can share it, and they can share a `TokenCreator` too.
- **Settings are copied** when you build a `TokenCreator` or a `TokenValidator`. A later change to the options has no effect.
- **A refused token is a result, not an exception.** `Error` is for your log. It never holds the value of a claim.
- **For the type `at+jwt`, RFC 9068 requires `client_id`, `jti` and `sub`.** Set `Subject`, and add the other two to `Claims`, as the example does. The library does not add them.
- **`iss`, `aud`, `sub`, `iat` and `exp` are not allowed in `Claims`.** The settings and the clock decide them.

### Keys of an issuer

A `TokenValidator` gets the issuer's public keys in one of two ways:

| Where the keys come from | How long they count |
| --- | --- |
| Your app puts them in `IssuerKeys`, or in `Keys` of an `OutsideProvider` | Until your app builds a new `TokenValidator` without them. See [Withdraw a key at once](#withdraw-a-key-at-once). |
| The issuer publishes them, and both settings stay empty | Up to 60 minutes after the last good read |

For published keys, the library reads the issuer's metadata document over `https`. Its address is the issuer followed by `/.well-known/openid-configuration`, or the one in `MetadataAddress`. A token check starts the next read:

- when the keys are 30 minutes old. They still count during this read.
- when a token names an unknown key ID, or when no keys count, for example after a failed read.

Two reads of one issuer start at least 5 minutes apart, whatever the cause.

This differs from `ConfigurationManager` in Microsoft.IdentityModel. By default, that class reads the keys again after 12 hours, tries again at once when its first read failed, and asks for a new read after a wrong signature. This library reads more often, waits 5 minutes after a failed read, and does not read again because of a wrong signature.

So change an issuer's key in this order:

1. Publish the new key beside the old one, with its own key ID.
2. Wait 60 minutes, so that every API has read it.
3. Sign with the new key.
4. Take the old key out of the key set after its last token has ended.

#### Withdraw a key at once

This is for a key that must no longer count, for example because its private part became known. The key is withdrawn once no running API can get it from the issuer, from its own memory or from its settings. Do all four steps, in this order:

1. **At the issuer,** make a new key with its own key ID, and sign with it. Publish only its public part. Take the old key out of the published key set, and out of any cache between the issuer and the APIs. For a key in OpenBao, [rotate it](#rotate-the-key), and then take the old version out with `min_decryption_version`, as in [Take an old version back](#take-an-old-version-back). If someone else runs the issuer, only they can do this step. Until they have, put only the issuer's other public keys in `IssuerKeys`, or in `Keys` of its `OutsideProvider`, and do not set `MetadataAddress`. The API then no longer reads the published keys. If an `OutsideProvider` has no other key, take it out. If the main issuer has no other key, stop the API until the issuer publishes a new one. An empty list is no way out, because the API then reads the published keys.
2. **In every app that gives the keys itself,** replace the old key with the new one in `IssuerKeys`, or in `Keys` of an `OutsideProvider`. A restart alone changes nothing there, because the app loads the old key again.
3. **Restart every copy of every API that trusts the issuer.** Without a restart, an API that reads the published keys can accept the old key for up to 60 minutes after its last read that still held the key. An app that gives the keys itself accepts the old key until it restarts.
4. **Check every copy of each API.** Send a token that the old key signed. It may have ended already. The answer must be 401, and the reason in the API's log must be `The token's kid names no key of its issuer.` For an `OutsideProvider` that you took out, it is `The token's issuer is not trusted.` Another reason does not show that the key is gone.

From then on, every token of the old key is refused, so callers need new tokens.

### Named choices

Each choice is off by default and changes one rule. Everything else stays as it is.

| Choice | Member | What changes |
| --- | --- | --- |
| [`ES512`](#es512) | `AllowES512`, on both options classes | The app signs with a P-521 key. The main issuer's P-521 keys count too. |
| [`ML-DSA`](#ml-dsa) | `AllowMLDsa`, on both options classes | The app signs with `ML-DSA-65` or `ML-DSA-87`. The main issuer's keys for both count too. |
| [Outside provider](#outside-provider) | `OutsideProviders` | Tokens of one more issuer count, with the one RSA algorithm that you name. |
| [Token type](#token-type) | `TokenType`, for the main issuer or for one outside provider | That exact type counts for this issuer, in place of `at+jwt`. |
| [Private export](#private-export) | `ExportPrivateJwkAsync` | A key gives out its private part. |

#### ES512

Set it on both sides. `ES384` still counts.

<!-- example: choice-es512 -->
```csharp
using ValhallaTech.Security.IdentityModel;

// The issuer signs with a P-521 key.
using var signingKey = SigningKey.Generate(SigningAlgorithms.ES512);
var creator = new TokenCreator(new TokenCreatorOptions
{
    Issuer = "https://login.example.com",
    SigningKey = signingKey,
    AllowES512 = true,
});

// The API accepts ES512 beside ES384, and reads the public keys from the issuer.
var validator = new TokenValidator(new TokenValidatorOptions
{
    Issuer = "https://login.example.com",
    Audience = "https://orders.example.com",
    AllowES512 = true,
});
```

#### ML-DSA

`ML-DSA` signatures are made to hold against quantum computers too. They are long: a token with one has over 4,000 characters, so check that your proxies allow such a header. Set the choice on both sides. `ES384` still counts.

Where the operating system does not support `ML-DSA`, making a key or a token gives a clear error, and a `TokenValidator` refuses `ML-DSA` tokens. `MLDsa.IsSupported` in `System.Security.Cryptography` tells you before.

<!-- example: choice-mldsa -->
```csharp
using ValhallaTech.Security.IdentityModel;

// The issuer signs with ML-DSA-65. The operating system of both sides must support ML-DSA.
using var signingKey = SigningKey.Generate(SigningAlgorithms.MLDsa65);
var creator = new TokenCreator(new TokenCreatorOptions
{
    Issuer = "https://login.example.com",
    SigningKey = signingKey,
    AllowMLDsa = true,
});

// The API accepts ML-DSA-65 and ML-DSA-87 beside ES384, and reads the public keys from the issuer.
var validator = new TokenValidator(new TokenValidatorOptions
{
    Issuer = "https://login.example.com",
    Audience = "https://orders.example.com",
    AllowMLDsa = true,
});
```

#### Outside provider

This is for an issuer outside your control that signs with RSA. Name `RS256` or `PS256`, whichever it uses. The library only checks such tokens and never makes them.

<!-- example: choice-outside-provider -->
```csharp
using ValhallaTech.Security.IdentityModel;

// Identify a user by iss together with sub, because two issuers can use the same sub.
var validator = new TokenValidator(new TokenValidatorOptions
{
    Issuer = "https://login.example.com",
    Audience = "https://orders.example.com",

    // The RSA keys of this provider count for its own tokens only, and only at 3072 bits or more.
    OutsideProviders = { new OutsideProvider("https://partner.example.net", "RS256") },
});
```

The provider's tokens must have your API's `Audience` in `aud`. Their type must be `at+jwt`, unless you set `TokenType` on the `OutsideProvider`.

#### Token type

Set this when an issuer writes another `typ` in its access tokens.

<!-- example: choice-token-type -->
```csharp
using ValhallaTech.Security.IdentityModel;

var validator = new TokenValidator(new TokenValidatorOptions
{
    Issuer = "https://login.example.com",
    Audience = "https://orders.example.com",

    // The exact typ of this issuer's access tokens, letter case included. It replaces at+jwt.
    TokenType = "access+jwt",
});
```

Many issuers write the plain type `JWT` in every kind of token, ID tokens included. If you set `TokenType` to `JWT`, give this API an `Audience` that belongs to it alone, so that no other kind of token has it.

#### Private export

Use this only to store a key that your app made. Load it with `SigningKey.FromJsonWebKey` at the next start.

<!-- example: choice-private-export -->
```csharp
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel;

internal static class StoredSigningKey
{
    private const string SecretName = "Tokens:SigningKey";

    // Run this once for each new key. saveSecretAsync writes to the app's secret store, such as a vault.
    public static async Task<string> CreateAsync(
        Func<string, string, CancellationToken, Task> saveSecretAsync,
        CancellationToken cancellationToken)
    {
        using var key = SigningKey.Generate();

        // This text holds the private key. Never log, publish or commit it.
        string privateKey = await key.ExportPrivateJwkAsync(cancellationToken);
        await saveSecretAsync(SecretName, privateKey, cancellationToken);

        // APIs get only this public part.
        return await key.ExportPublicJwkAsync(cancellationToken);
    }

    // Run this at every start. The app's configuration reads the key from the secret store.
    public static SigningKey Load(IConfiguration configuration)
    {
        string privateKey = configuration[SecretName]
            ?? throw new InvalidOperationException($"The setting {SecretName} is missing.");

        return SigningKey.FromJsonWebKey(new JsonWebKey(privateKey));
    }
}
```

To publish a key, use `ExportPublicJwkAsync` or `TokenKey.ExportPublicKeySetAsync`. Neither ever holds the private part.

### Encrypted tokens

Encrypt a token when its claims must stay hidden from whoever carries it. The library signs the token first, and then encrypts it for one API with `ECDH-ES+A256KW` and `A256GCM`.

<!-- example: encrypted-tokens -->
```csharp
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel;

// The API has a key pair for decryption only, and gives the public part to the issuer.
using var decryptionKey = DecryptionKey.Generate();
string encryptionKey = await decryptionKey.ExportPublicJwkAsync();

// The issuer signs each token, and then encrypts it for this one API.
using var signingKey = SigningKey.Generate();
string issuerKey = await signingKey.ExportPublicJwkAsync();
var creator = new TokenCreator(new TokenCreatorOptions
{
    Issuer = "https://login.example.com",
    SigningKey = signingKey,
});
var recipient = EncryptionKey.FromJsonWebKey(new JsonWebKey(encryptionKey));
string token = await creator.CreateEncryptedAsync(
    new TokenDescription { Audience = "https://orders.example.com", Subject = "user-1" },
    recipient);

// The API opens the token, and then checks the signed token inside.
var validator = new TokenValidator(new TokenValidatorOptions
{
    Issuer = "https://login.example.com",
    Audience = "https://orders.example.com",
    IssuerKeys = { new JsonWebKey(issuerKey) },
    DecryptionKeys = { decryptionKey },
});
TokenCheckResult result = await validator.CheckAsync(token);
```

- **Use a key pair for decryption only.** A key pair that signs never decrypts, and the other way around.
- **Make few decryption keys, and keep them.** A key from `DecryptionKey.Generate` or `DecryptionKey.FromJsonWebKey` holds one copy per processor in memory, so that it can open as many tokens at once. Load it at the start of the app, and not for each token.
- **A key from `DecryptionKey.FromECDiffieHellman` opens one token at a time,** because the library never copies your key object. For many tokens a second, use `FromJsonWebKey`.
- **Signed tokens without encryption are still accepted** when `DecryptionKeys` holds a key. If every token must be encrypted, set that at the issuer.
- **Every token that does not open gives the same error,** whatever the cause.

To change a decryption key:

1. Add the new key to `DecryptionKeys` beside the old one, and restart the API.
2. Give the new public key to every sender.
3. Take the old key out after the last token for it has ended, and restart again.

### Sign with a key in OpenBao

OpenBao makes the key, keeps it and signs with it. The app never sees the private part. This works with `ecdsa-p384`, and with `ecdsa-p521`, `mldsa-65` and `mldsa-87` after their [named choice](#named-choices).

#### Set up OpenBao

Turn on the transit secrets engine and make a key. Do not make the key exportable, because OpenBao cannot take that back.

```shell
bao secrets enable transit
bao write transit/keys/tokens type=ecdsa-p384
```

Give the app an OpenBao token that may only read this one key and sign with it:

```hcl
path "transit/keys/tokens" {
  capabilities = ["read"]
}

path "transit/sign/tokens" {
  capabilities = ["update"]
}
```

```shell
bao policy write token-signer token-signer.hcl
```

#### Sign and publish

The example is a web app, so its project uses `Microsoft.NET.Sdk.Web`.

<!-- example: openbao-signing -->
```csharp
using ValhallaTech.Security.IdentityModel;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
string tokenFile = builder.Configuration["OpenBao:TokenFile"]
    ?? throw new InvalidOperationException("The setting OpenBao:TokenFile is missing.");

// OpenBao made this ecdsa-p384 key, and signs with it. The private part never leaves OpenBao.
using var signingKey = new OpenBaoSigningKey(new OpenBaoOptions
{
    Address = builder.Configuration.GetValue<Uri>("OpenBao:Address"),
    KeyName = builder.Configuration["OpenBao:KeyName"],

    // An OpenBao Agent keeps a fresh token in this file. The token may only read this key and sign with it.
    GetToken = async ct => (await File.ReadAllTextAsync(tokenFile, ct)).Trim(),
});
var creator = new TokenCreator(new TokenCreatorOptions
{
    Issuer = builder.Configuration["Tokens:Issuer"],
    SigningKey = signingKey,
});
string token = await creator.CreateSignedAsync(new TokenDescription
{
    Audience = "https://orders.example.com",
    Subject = "user-1",
});

// Publish this at the issuer's jwks_uri, and make it again for each request. It holds the public part of each key
// version that still counts.
string keySet = await TokenKey.ExportPublicKeySetAsync([signingKey]);
```

- **`Address` must be `https`,** or `http` on the same machine.
- **When OpenBao cannot sign, no token is made.** `CreateSignedAsync` throws an `InvalidOperationException` that names the key. One request to OpenBao may take 10 seconds.
- **Your own `BackchannelHttpHandler` must not follow redirects.** Set its `AllowAutoRedirect` to `false`. For an `http` address, set `UseProxy` to `false` too.

#### Rotate the key

A rotation makes a new version of the key, with a new key ID:

```shell
bao write -f transit/keys/tokens/rotate
```

The library can sign with the old version for up to 5 more minutes. The published key set is read fresh each time and holds both versions, so tokens of the old version still count.

An API that read the key set less than 5 minutes before can refuse the first tokens of the new version, for up to 5 minutes. To change keys without this gap, use a second key instead:

1. Make a second key in OpenBao, and allow the app to use it.
2. Publish both keys with `TokenKey.ExportPublicKeySetAsync`.
3. Wait 60 minutes, so that every API has read the new set.
4. Sign with a `TokenCreator` for the second key.
5. Take the first key out of the set after its last token has ended.

#### Take an old version back

Only a higher `min_decryption_version` takes a version out of the published key set. A rotation alone does not. This command takes back every version below 2:

```shell
bao write transit/keys/tokens/config min_decryption_version=2
```

Do it after the last token of the old version has ended. If that version must no longer count at once, this command is only one part of the work, so follow [Withdraw a key at once](#withdraw-a-key-at-once). If `min_encryption_version` is set, raise it first, because OpenBao refuses a `min_decryption_version` above it.

## API

Every public member has a description that your editor shows. These are the types to start from:

| Type | What it is for |
| --- | --- |
| `TokenCreator`, `TokenCreatorOptions`, `TokenDescription` | Make signed and encrypted tokens |
| `TokenValidator`, `TokenValidatorOptions`, `TokenCheckResult` | Check tokens |
| `OutsideProvider` | Name an outside issuer that signs with RSA |
| `SigningKey`, `SigningAlgorithms` | A signing key from .NET, from a JSON Web Key, or a new one |
| `OpenBaoSigningKey`, `OpenBaoOptions` | A signing key in OpenBao |
| `DecryptionKey`, `EncryptionKey` | The API's key pair for encrypted tokens, and its public part for the sender |
| `TokenKey` | What signing and decryption keys share: the export of public keys and of key sets |

A key that you pass in as a .NET object stays yours to dispose. Dispose the keys that the library made or read for you.

## Contributing

Pull requests are accepted. See [how to contribute](https://github.com/IronSloth/IdentityModel-Supa/blob/master/README.md#contributing), and use the [issues](https://github.com/IronSloth/IdentityModel-Supa/issues) for bugs and ideas. Report a vulnerability in private, as [SECURITY.md](https://github.com/IronSloth/IdentityModel-Supa/blob/master/SECURITY.md) says.

## License

[Apache License 2.0](https://github.com/IronSloth/IdentityModel-Supa/blob/master/LICENSE) (`Apache-2.0`), Copyright 2026 (c) ValhallaTech. Portions Copyright 2022 (c) Scott Brady.
