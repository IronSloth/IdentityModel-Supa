using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel.AspNetCore;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>
/// An API with DPoP turned on, and a caller with a key of its own. Each request is signed in as ASP.NET Core does it, which
/// checks the token and the proof, and records the proof as used.
/// </summary>
internal sealed class DPoPRequests
{
    private const string Host = "api.test";
    private const string Path = "/me";

    private readonly ServiceProvider _services;
    private readonly string _token;
    private readonly SigningCredentials _callerKey;
    private readonly Dictionary<string, object> _callerJwk;

    /// <summary>Proofs that no request has used yet.</summary>
    private readonly Queue<string> _proofs = new();

    private DPoPRequests(
        ServiceProvider services,
        string token,
        SigningCredentials callerKey,
        Dictionary<string, object> callerJwk)
    {
        _services = services;
        _token = token;
        _callerKey = callerKey;
        _callerJwk = callerJwk;
    }

    /// <summary>Sets up the API, and makes the caller's key and a token that names it.</summary>
    internal static async Task<DPoPRequests> CreateAsync()
    {
        var callerKey = new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP384));
        JsonWebKey jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(callerKey);

        var issuerKey = new SharedKey(SigningAlgorithms.ES384);
        TokenDescription description = LibrarySide.Describe(GoodToken.s_longLifetime);
        description.Claims["cnf"] = new Dictionary<string, string>
        {
            ["jkt"] = Base64Url.EncodeToString(jwk.ComputeJwkThumbprint()),
        };
        string token = await issuerKey.Creator.CreateSignedAsync(description).ConfigureAwait(false);

        return new DPoPRequests(
            BuildServices(await issuerKey.ReadPublicPartAsync().ConfigureAwait(false)),
            token,
            new SigningCredentials(callerKey, SecurityAlgorithms.EcdsaSha384),
            new Dictionary<string, object> { ["kty"] = jwk.Kty, ["crv"] = jwk.Crv, ["x"] = jwk.X, ["y"] = jwk.Y });
    }

    /// <summary>Makes new proofs, because each one counts once. Any that are left from before are dropped.</summary>
    /// <param name="count">How many requests follow.</param>
    internal void MakeProofs(int count)
    {
        _proofs.Clear();
        for (int i = 0; i < count; i++)
        {
            _proofs.Enqueue(MakeProof());
        }
    }

    /// <summary>Signs a request in with the next proof.</summary>
    internal Task SignInAsync() => SignInAsync(_proofs.Dequeue());

    /// <summary>Shows that the API accepts a new proof, and refuses it the second time.</summary>
    internal async Task ProveAsync()
    {
        string proof = MakeProof();
        await SignInAsync(proof).ConfigureAwait(false);
        await SameResult.ShouldRefuseAsync(() => SignInAsync(proof)).ConfigureAwait(false);
    }

    private static ServiceProvider BuildServices(JsonWebKey issuerKey)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddHouseTokenAuthentication(options =>
        {
            options.Issuer = GoodToken.Issuer;
            options.Audience = GoodToken.Audience;
            options.IssuerKeys.Add(issuerKey);
            options.DPoP = new DPoPOptions { RunsAsOneCopy = true };
        });

        return services.BuildServiceProvider();
    }

    private string MakeProof() => MicrosoftSide.Make(new SecurityTokenDescriptor
    {
        TokenType = "dpop+jwt",
        AdditionalHeaderClaims = new Dictionary<string, object> { ["jwk"] = _callerJwk },
        IssuedAt = DateTime.UtcNow,
        Claims = new Dictionary<string, object>
        {
            [JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString(),
            ["htm"] = HttpMethods.Get,
            ["htu"] = $"https://{Host}{Path}",
            ["ath"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(_token))),
        },
        SigningCredentials = _callerKey,
    });

    private async Task SignInAsync(string proof)
    {
        // ASP.NET Core has one scope of services and one context for each request.
        AsyncServiceScope scope = _services.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget = Path;
            context.Request.Method = HttpMethods.Get;
            context.Request.Scheme = Uri.UriSchemeHttps;
            context.Request.Host = new HostString(Host);
            context.Request.Path = Path;
            context.Request.Headers.Authorization = $"DPoP {_token}";
            context.Request.Headers["DPoP"] = proof;

            AuthenticateResult result = await context.AuthenticateAsync().ConfigureAwait(false);
            if (!result.Succeeded)
            {
                throw new InvalidOperationException("The API refused a request with a DPoP proof.", result.Failure);
            }
        }
    }
}
