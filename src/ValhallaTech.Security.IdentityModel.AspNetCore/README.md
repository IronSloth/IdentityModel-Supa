# ValhallaTech.Security.IdentityModel.AspNetCore

Protects an ASP.NET Core API in one step, checks DPoP proofs, and adds password rules to ASP.NET Core Identity.

## Table of Contents

- [Background](#background)
- [Install](#install)
- [Usage](#usage)
  - [Protect an API](#protect-an-api)
  - [Require DPoP](#require-dpop)
  - [Password rules](#password-rules)
- [API](#api)
- [Contributing](#contributing)
- [License](#license)

## Background

The token rules come from the core package, [`ValhallaTech.Security.IdentityModel`](https://github.com/IronSloth/IdentityModel-Supa/blob/master/src/ValhallaTech.Security.IdentityModel/README.md). Its readme covers how to make tokens, how long an issuer's keys count, and the [named choices](https://github.com/IronSloth/IdentityModel-Supa/blob/master/src/ValhallaTech.Security.IdentityModel/README.md#named-choices). This package puts those rules in front of an API.

## Install

.NET 11.0.1 is the minimum. First [set up the feed](https://github.com/IronSloth/IdentityModel-Supa/blob/master/README.md#set-up-the-feed), once for each solution. Then add the package, which brings the core package with it:

```shell
dotnet add package ValhallaTech.Security.IdentityModel.AspNetCore
```

## Usage

The examples assume a project with `Microsoft.NET.Sdk.Web` and implicit usings.

### Protect an API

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

`Tokens:Issuer` is the issuer exactly as its tokens write it in `iss`. `Tokens:Audience` is the name of this API in `aud`. The app does not start when a setting is missing or not allowed, and the error names the setting.

**Every endpoint needs a good token,** because of the fallback policy in the example. For an endpoint that is open to everyone, add `AllowAnonymous()` or `[AllowAnonymous]`. Without the fallback policy, only endpoints with `RequireAuthorization()` or `[Authorize]` are protected.

- **The [named choices](https://github.com/IronSloth/IdentityModel-Supa/blob/master/src/ValhallaTech.Security.IdentityModel/README.md#named-choices) are options here too:** `AllowES512`, `AllowMLDsa`, `OutsideProviders` and `TokenType`. So are `IssuerKeys` and `DecryptionKeys`.
- **Claims keep their names from the token.** For claims named `role` or `roles`, use a policy with `RequireClaim("role", "admin")`. `[Authorize(Roles = "admin")]` and `Identity.Name` read other, longer claim names.
- **With more than one issuer, identify a user by `iss` together with `sub`.** Two issuers can use the same `sub`.
- **In an app that also calls `AddIdentity`,** the cookie scheme of Identity is the default. Name this scheme on each API endpoint, for example with `[Authorize(AuthenticationSchemes = "Bearer")]`. An endpoint that has only the fallback policy asks for that cookie there, and not for a token.

The API answers a refused request with an empty body. The reason goes to the app's log, at level Information.

| Answer | `WWW-Authenticate` | When |
| --- | --- | --- |
| 401 | `Bearer` | The request has no token |
| 401 | `Bearer error="invalid_token"` | The token was refused |

### Require DPoP

With DPoP (RFC 9449), a token works only together with the private key of its caller. The caller signs a new proof for each request. The API then accepts the `DPoP` scheme only, and refuses a token that is sent as `Bearer`.

The issuer must support DPoP too, because it writes the thumbprint of the caller's key into the token, in `cnf.jkt`.

**Algorithms of a proof.** A proof may use `ES384`, and `ES512` when the API sets `AllowES512`. It may never use `ML-DSA`, even when the API sets `AllowMLDsa` for its tokens.

#### Before you turn it on

| Set | Why |
| --- | --- |
| `AllowedHosts`, to the API's own host names | A proof names the host that the caller used, and the API compares it with the host of the request |
| Forwarded headers, when the API is behind a proxy | The API must see the scheme and the host that the caller used. See [Behind a proxy](#behind-a-proxy). |
| A clock that is kept right on every server, for example with NTP | The time decides whether a proof is recent. A proof counts for 60 seconds. The clocks of all copies of the API must be within 60 seconds of each other. |
| Tokens with a short lifetime, at the issuer | The lifetime decides how long a caller can use a token. New tokens of the core package last 10 minutes. |
| `RunsAsOneCopy` or `SharedProofRecord`, exactly one | Each proof counts once, so the API must remember the proofs that were used |

Leave the switch `Microsoft.IdentityModel.Tokens.UseClaimsIdentityType` off, which is its default. With DPoP and this switch on, the API refuses every token. Leave `CryptoProviderFactory.Default` as it is too. The app does not start with DPoP when that factory was replaced.

#### One copy of the API

Set `RunsAsOneCopy` only when one copy runs at any time, even during an update. Used proofs are then kept in memory, and a restart forgets them.

<!-- example: dpop-one-copy -->
```csharp
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.HostFiltering;
using ValhallaTech.Security.IdentityModel.AspNetCore;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

// A proof names the host that the caller used, so the API answers to its own names only.
builder.Services.Configure<HostFilteringOptions>(options => options.AllowedHosts = ["orders.example.com"]);

builder.Services.AddHouseTokenAuthentication(options =>
{
    options.Issuer = builder.Configuration["Tokens:Issuer"];
    options.Audience = builder.Configuration["Tokens:Audience"];

    // Only for an API that never runs as two copies, not even while a new version replaces the old one.
    options.DPoP = new DPoPOptions { RunsAsOneCopy = true };
});

// Every endpoint needs a good token, unless it says AllowAnonymous().
builder.Services.AddAuthorizationBuilder()
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

WebApplication app = builder.Build();
app.MapGet("/me", (ClaimsPrincipal user) => user.FindFirst("sub")?.Value).RequireAuthorization();
await app.RunAsync();
```

When the date of the server goes back, the API can answer 503 for a while, because it cannot tell whether a proof is new. Correct the clock, and then restart the API to end this at once.

#### More than one copy

All copies share one record of the used proofs. Write a class for `IDPoPProofRecord` with the store that you have. This example uses Valkey, with the package `StackExchange.Redis`, behind a proxy that ends TLS.

<!-- example: dpop-shared-record -->
```csharp
using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.HostFiltering;
using Microsoft.AspNetCore.HttpOverrides;
using StackExchange.Redis;
using ValhallaTech.Security.IdentityModel.AspNetCore;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
string Setting(string name) => builder.Configuration[name]
    ?? throw new InvalidOperationException($"The setting {name} is missing.");

// A proof names the host that the caller used, so the API answers to its own names only.
builder.Services.Configure<HostFilteringOptions>(options => options.AllowedHosts = ["orders.example.com"]);

// This proxy ends TLS, passes the Host header on, and sets X-Forwarded-Proto to the caller's scheme.
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedProto;
    options.KnownProxies.Add(IPAddress.Parse(Setting("Proxy:Address")));
});

// One connection for the life of the app. In Valkey, set maxmemory-policy noeviction, appendonly yes and
// appendfsync always, so that it keeps every used proof, even when it restarts.
await using ConnectionMultiplexer valkey =
    await ConnectionMultiplexer.ConnectAsync(Setting("ConnectionStrings:Valkey"));
builder.Services.AddSingleton<IDatabase>(valkey.GetDatabase());

builder.Services.AddHouseTokenAuthentication(options =>
{
    options.Issuer = Setting("Tokens:Issuer");
    options.Audience = Setting("Tokens:Audience");
    options.DPoP = new DPoPOptions
    {
        SharedProofRecord = services => new ValkeyProofRecord(services.GetRequiredService<IDatabase>()),
    };
});

// Every endpoint needs a good token, unless it says AllowAnonymous().
builder.Services.AddAuthorizationBuilder()
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

WebApplication app = builder.Build();

// Keep this order: authentication needs the scheme that UseForwardedHeaders sets.
app.UseForwardedHeaders();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/me", (ClaimsPrincipal user) => user.FindFirst("sub")?.Value).RequireAuthorization();
await app.RunAsync();

internal sealed class ValkeyProofRecord(IDatabase valkey) : IDPoPProofRecord
{
    // One SET command looks and adds in one atomic step. It answers false for a proof that was used before.
    public async ValueTask<bool> TryAddAsync(string proofId, TimeSpan keepFor, CancellationToken ct) =>
        await valkey
            .StringSetAsync($"dpop-proof:{proofId}", "used", keepFor, ValueCondition.NotExists)
            .WaitAsync(ct);
}
```

- **In Valkey, set `maxmemory-policy noeviction`.** The server then never drops a used proof to free memory.
- **Set `appendonly yes` and `appendfsync always` too.** A restart of the server then keeps the used proofs. Each write waits for the disk, so writes are slower, and a fast disk helps.
- **A failover to a replica can lose the newest entries,** because Valkey copies them to its replicas a moment later.
- **With another store, look and add in one atomic step.** Keep each entry for the whole `keepFor`, which is 180 seconds.
- **Stay asynchronous all the way, and pass the cancellation on.** Throw when the store cannot be reached.
- **When the record fails or takes more than 2 seconds, the API answers 503** and the endpoint does not run.

#### Behind a proxy

- **Call `UseForwardedHeaders()`, then `UseAuthentication()`, then `UseAuthorization()`,** as the example does. Authentication needs the scheme that the first call sets.
- **Name your proxies** in `KnownProxies` or `KnownIPNetworks`, so that only their headers count.
- **Let the proxy pass the caller's `Host` header on.** Then `AllowedHosts` needs only the API's own names.
- **If the proxy sends the caller's host in `X-Forwarded-Host` instead,** add `ForwardedHeaders.XForwardedHost`, and set `AllowedHosts` of `ForwardedHeadersOptions` to the API's own names. ASP.NET Core checks the `AllowedHosts` of the app before it reads that header. So that list also needs the name that the proxy itself sends in `Host`.
- **If the proxy takes a prefix off the path,** let it send the prefix in `X-Forwarded-Prefix`, and add `ForwardedHeaders.XForwardedPrefix`.
- **The proxy must pass the rest of the path on unchanged.** A proof names the path as the caller sent it, with its percent-encoding. So turn off any rewriting, decoding or cleaning of paths.
- **Dot segments,** such as the `..` in `/a/../b`: when the app has a path base, the API refuses a path that holds them.

#### Call an API that requires DPoP

This client uses the package `Duende.AccessTokenManagement`, version 4.3.0. It gets a token for its key and adds a new proof to every request.

<!-- example: dpop-caller -->
```csharp
using Duende.AccessTokenManagement;
using Duende.AccessTokenManagement.DPoP;

HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
string Setting(string name) => builder.Configuration[name]
    ?? throw new InvalidOperationException($"The setting {name} is missing.");

var clientName = ClientCredentialsClientName.Parse("orders");
builder.Services.AddClientCredentialsTokenManagement().AddClient(clientName, client =>
{
    client.TokenEndpoint = new Uri(Setting("Orders:TokenEndpoint"));
    client.ClientId = ClientId.Parse(Setting("Orders:ClientId"));
    client.ClientSecret = ClientSecret.Parse(Setting("Orders:ClientSecret"));

    // A private P-384 JWK with the alg ES384. Keep it in the app's secret store, like the client secret.
    client.DPoPJsonWebKey = DPoPProofKey.Parse(Setting("Orders:ProofKey"));
});

// This client gets a token for the key, and sends each request with the token and a new proof.
builder.Services.AddClientCredentialsHttpClient(
    "orders",
    clientName,
    client => client.BaseAddress = new Uri("https://orders.example.com"));

using IHost host = builder.Build();
HttpClient orders = host.Services.GetRequiredService<IHttpClientFactory>().CreateClient("orders");
string answer = await orders.GetStringAsync("/me");
```

You can make the key with `SigningKey.Generate()` and `ExportPrivateJwkAsync()` of the core package. Use a key of its own for each client.

**Characters in a path.** Version 4.3.0 of this client writes some encoded characters decoded in the proof. The proof then names another path than the request, and the API answers 401. So keep these out of the paths that you call:

- an encoded ``! # $ & ' ( ) * + , / : ; = ? @ [ \ ]``, such as `%40` for `@`;
- an encoded `%` before two hex digits, such as `%2541`;
- an encoded space at the end of the path.

For example, use the ID of a user in a path, and not an email address. Other encoded characters work, such as the space in `/users/a%20b` and the `é` in `/users/caf%C3%A9`.

#### Answers with DPoP

| Answer | `WWW-Authenticate` | When |
| --- | --- | --- |
| 401 | `DPoP algs="ES384"` | The request has no token with the `DPoP` scheme |
| 401 | `DPoP error="invalid_token", algs="ES384"` | The token was refused, or it does not name the key of the proof |
| 401 | `DPoP error="invalid_dpop_proof", algs="ES384"` | The proof was refused |
| 503 | none | The record of used proofs failed, or gave no answer within 2 seconds |

With `AllowES512`, `algs` is `ES384 ES512`.

### Password rules

`AddExtendedPasswordRules` adds two rules to those of ASP.NET Core Identity: a maximum length, and a maximum number of identical characters in a row.

<!-- example: password-rules -->
```csharp
using Microsoft.AspNetCore.Identity;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

// Add the rules to the app's own Identity setup, next to its user store.
builder.Services.AddIdentityCore<IdentityUser>()
    .AddExtendedPasswordRules(options =>
    {
        options.RequiredLength = 15;
        options.MaxLength = 128;
        options.MaxConsecutiveChars = 3;
    });
```

- **Set `RequiredLength`.** It stays 6, the default of ASP.NET Core Identity, unless you set it. The house minimum is 15 when a password is the only factor.
- **Set `MaxLength` and `MaxConsecutiveChars` only inside this call.** Do not rely on a configuration section that is bound to `IdentityOptions` for these two. To take a limit from configuration, read the value inside the call: `options.MaxLength = builder.Configuration.GetValue<int?>("PasswordLimits:MaxLength");`.
- **Do not add `ExtendedPasswordValidator` yourself.** The call does it, and a second one would show each error twice.
- **The app does not start with an invalid setting,** such as a `MaxLength` of 0 or one below `RequiredLength`. The error names the setting.
- **To change or translate the messages,** derive a class from `ExtendedIdentityErrorDescriber`, and register it with `AddErrorDescriber`.

#### The password field

The form tag `<newpassword>` writes an `<input type="password">` with your rules in its `passwordrules`, `minlength` and `maxlength` attributes. Password managers can then make a password that fits.

```cshtml
@addTagHelper *, ValhallaTech.Security.IdentityModel.AspNetCore

<newpassword asp-for="Password" />
```

Put `[Required]` on the property in your model. The tag does not make the field required, and ASP.NET Core gives your code null for a field that was left empty.

## API

Every public member has a description that your editor shows. These are the types to start from:

| Type | What it is for |
| --- | --- |
| `TokenAuthenticationExtensions` | `AddHouseTokenAuthentication`, the one step for an API |
| `TokenAuthenticationOptions` | The settings of the API: those of `TokenValidatorOptions` in the core package, and `DPoP` |
| `DPoPOptions`, `IDPoPProofRecord` | Turn DPoP on, and connect a shared record of used proofs |
| `ExtendedPasswordExtensions`, `ExtendedPasswordOptions` | `AddExtendedPasswordRules` and its settings |
| `ExtendedIdentityErrorDescriber` | The messages of the password rules |
| `ExtendedPasswordValidator<TUser>` | The check itself, for an app that does not use the one step |
| `NewPasswordTagHelper` | The form tag `<newpassword>` |

## Contributing

Pull requests are accepted. See [how to contribute](https://github.com/IronSloth/IdentityModel-Supa/blob/master/README.md#contributing), and use the [issues](https://github.com/IronSloth/IdentityModel-Supa/issues) for bugs and ideas. Report a vulnerability in private, as [SECURITY.md](https://github.com/IronSloth/IdentityModel-Supa/blob/master/SECURITY.md) says.

## License

[Apache License 2.0](https://github.com/IronSloth/IdentityModel-Supa/blob/master/LICENSE) (`Apache-2.0`), Copyright 2026 (c) ValhallaTech. Portions Copyright 2022 (c) Scott Brady.
