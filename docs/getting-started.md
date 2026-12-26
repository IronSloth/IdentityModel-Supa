# Getting started

You build two small web apps: an issuer that makes tokens, and an API that accepts them. You run both on your own machine and call the API with a token.

You need .NET 11.0.1 or later, PowerShell 7.4 or later, and the package feed set up as [Set up the feed](../README.md#set-up-the-feed) says. Make one folder for both apps, and save `nuget.config` in it.

## Table of Contents

- [Make the issuer](#make-the-issuer)
- [Make the API](#make-the-api)
- [Run both and call the API](#run-both-and-call-the-api)
- [Before you use this for real](#before-you-use-this-for-real)

## Make the issuer

Make the app and add the core package:

```powershell
dotnet new web -o Issuer
cd Issuer
dotnet add package ValhallaTech.Security.IdentityModel
```

Replace `Program.cs` with this:

<!-- example: getting-started-issuer -->
```csharp
using System.Security.Cryptography;
using System.Text;
using ValhallaTech.Security.IdentityModel;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
string issuer = Required("Tokens:Issuer");
string audience = Required("Tokens:Audience");
string clientId = Required("Client:Id");
byte[] clientSecret = Encoding.UTF8.GetBytes(Required("Client:Secret"));

// The key comes from the settings, so a token made before a restart still works after it.
using var privateKey = ECDsa.Create();
privateKey.ImportFromPem(Required("Tokens:SigningKey"));
using var signingKey = SigningKey.FromECDsa(privateKey);
var creator = new TokenCreator(new TokenCreatorOptions { Issuer = issuer, SigningKey = signingKey });

WebApplication app = builder.Build();

// The API looks here for the address of the keys, and then reads the keys.
app.MapGet("/.well-known/openid-configuration", () => new { issuer, jwks_uri = $"{issuer}/keys" });

// Anyone may read the public part of the key. The private part never leaves this app. Each request makes the key
// set again, so a key that you move to OpenBao can change there without a restart of this app.
app.MapGet("/keys", async (CancellationToken ct) =>
    Results.Text(await TokenKey.ExportPublicKeySetAsync([signingKey], ct), "application/json"));

// Only the client that knows the secret gets a token, and the token names that client. It lasts 10 minutes.
app.MapPost("/token", async (HttpRequest request, HttpResponse response, CancellationToken ct) =>
{
    IFormCollection form = request.HasFormContentType ? await request.ReadFormAsync(ct) : FormCollection.Empty;
    byte[] secret = Encoding.UTF8.GetBytes(form["client_secret"].ToString());

    // FixedTimeEquals takes the same time wherever the first wrong character is, so the time gives no hint.
    if (form["client_id"] != clientId || !CryptographicOperations.FixedTimeEquals(secret, clientSecret))
    {
        return Results.Unauthorized();
    }

    string token = await creator.CreateSignedAsync(
        new TokenDescription
        {
            Audience = audience,
            Subject = clientId,
            Claims = { ["client_id"] = clientId, ["jti"] = Guid.NewGuid().ToString() },
        },
        ct);
    response.Headers.CacheControl = "no-store"; // No cache may keep a copy of the token.
    return Results.Ok(new { access_token = token, token_type = "Bearer" });
});

await app.RunAsync();

// The app does not start without its settings.
string Required(string name) => builder.Configuration[name] is { } value && !string.IsNullOrWhiteSpace(value)
    ? value
    : throw new InvalidOperationException($"The setting {name} is missing.");
```

Then make the settings. The first commands make a new signing key and a new client secret, and keep both in [user secrets](https://learn.microsoft.com/aspnet/core/security/app-secrets), outside your project folder. Run them in the `Issuer` folder:

```powershell
dotnet user-secrets init
$pem = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP384).ExportPkcs8PrivateKeyPem()
@{ 'Tokens:SigningKey' = $pem } | ConvertTo-Json | dotnet user-secrets set
$secret = [Security.Cryptography.RandomNumberGenerator]::GetHexString(64)
dotnet user-secrets set 'Client:Secret' $secret
dotnet user-secrets set 'Client:Id' 'web-shop'
dotnet user-secrets set 'Tokens:Issuer' 'https://localhost:5001'
dotnet user-secrets set 'Tokens:Audience' 'https://orders.example.com'
```

Keep this window open. You use `$secret` again when you call the API.

`Tokens:Issuer` is the real `https` address of the issuer, with no slash at the end. If a setting is missing, the issuer does not start, and the error names the setting.

## Make the API

In a second window, go to the folder that holds `nuget.config`. The API needs only the ASP.NET Core package:

```powershell
dotnet new web -o Api
cd Api
dotnet add package ValhallaTech.Security.IdentityModel.AspNetCore
```

Replace `Program.cs` with this:

<!-- example: getting-started-api -->
```csharp
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using ValhallaTech.Security.IdentityModel.AspNetCore;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

// The API reads the public keys from the issuer's address by itself. It does not start without both settings.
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

The API has two settings. Run these in the `Api` folder:

```powershell
dotnet user-secrets init
dotnet user-secrets set 'Tokens:Issuer' 'https://localhost:5001'
dotnet user-secrets set 'Tokens:Audience' 'https://orders.example.com'
```

Both values must be exactly the same as in the issuer. If the API does not start, see [The app does not start](refused-tokens.md#the-app-does-not-start).

## Run both and call the API

Trust the .NET development certificate once on your machine:

```powershell
dotnet dev-certs https --trust
```

In a new window, start the issuer from the `Issuer` folder:

```powershell
dotnet run -- --urls https://localhost:5001
```

In the second window, start the API from the `Api` folder:

```powershell
dotnet run -- --urls https://localhost:5002
```

Go back to the first window, which holds `$secret`. Get a token from `/token` with the form fields `client_id` and `client_secret`, and call `/me` with it:

```powershell
$answer = Invoke-RestMethod https://localhost:5001/token -Method Post -Body @{ client_id = 'web-shop'; client_secret = $secret }
Invoke-RestMethod https://localhost:5002/me -Headers @{ Authorization = "Bearer $($answer.access_token)" }
```

You see `web-shop`, the subject of the token. Now call without a token:

```powershell
(Invoke-WebRequest https://localhost:5002/me -SkipHttpErrorCheck).StatusCode
```

You see `401`. The token lasts 10 minutes. If the API refuses a token that you expected it to accept, [find the reason](refused-tokens.md#find-the-reason) in the API's log.

## Before you use this for real

This issuer is for learning. It knows one client, and it signs in no users. For users, use an identity provider that is made for it.

- **Keep the private key and the client secret safe.** User secrets load only in Development. In production, keep the key in [OpenBao](../src/ValhallaTech.Security.IdentityModel/README.md#sign-with-a-key-in-openbao) or in a secret store, and keep the client secret in a secret store. Never commit either one.
- **Listen on `https` only.** The client sends its secret to `/token`.
- **Limit how often `/token` and `/keys` can be called.**
- **Make the key set for each request,** as `/keys` does here. Then a key that you change or take back in OpenBao also changes in the published set.
- **Change keys in order.** Follow the order under [Keys of an issuer](../src/ValhallaTech.Security.IdentityModel/README.md#keys-of-an-issuer). For a key that must no longer count, follow [Withdraw a key at once](../src/ValhallaTech.Security.IdentityModel/README.md#withdraw-a-key-at-once).
