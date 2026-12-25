using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
#region example: getting-started-issuer
using System.Security.Cryptography;
using System.Text;
using ValhallaTech.Security.IdentityModel;

#endregion
#region example: getting-started-api
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using ValhallaTech.Security.IdentityModel.AspNetCore;

#endregion

namespace ReadmeExamples;

/// <summary>
/// The guide examples <c>getting-started-issuer</c> and <c>getting-started-api</c>. Both apps run together in memory, and
/// the API reads the published keys from the issuer app.
/// </summary>
[Trait("AC", "AC-60")]
public class GettingStartedTests
{
    private const string Issuer = "https://login.example.com";
    private const string Audience = "https://orders.example.com";
    private const string ClientId = "web-shop";
    private const string RightSecret = "right";

    private readonly string _clientSecret = RandomNumberGenerator.GetHexString(64);

    /// <summary>The client ID and the secret of each request that must not get a token.</summary>
    public static IEnumerable<TheoryDataRow<string?, string?>> RefusedClients =>
    [
        Row("a wrong secret", ClientId, "wrong"),
        Row("a wrong secret of the right length", ClientId, new string('0', 64)),
        Row("an empty secret", ClientId, string.Empty),
        Row("no secret", ClientId, null),
        Row("the ID of another client", "other", RightSecret),
        Row("no form", null, null),
    ];

    /// <summary>The API accepts a token of the issuer app, and finds the client in it.</summary>
    [Fact(DisplayName = "AC-60 guide example getting-started: the API accepts a token of the issuer")]
    public async Task Should_GiveTheSubject_When_TheTokenComesFromTheIssuerApp()
    {
        await using ExampleApp issuer = await StartIssuerAsync(NewIssuerSettings());
        using HttpMessageHandler backchannel = await issuer.CreateHandlerAsync();
        await using ExampleApp api = await StartApiAsync(backchannel);
        string token = await GetTokenAsync(backchannel);

        (int Status, string Body) answer = await CallApiAsync(api, token);

        answer.Should().Be((StatusCodes.Status200OK, ClientId));
    }

    /// <summary>The API refuses a request without a token.</summary>
    [Fact(DisplayName = "AC-60 guide example getting-started: the API refuses a request without a token")]
    public async Task Should_Answer401_When_TheRequestHasNoToken()
    {
        await using ExampleApp issuer = await StartIssuerAsync(NewIssuerSettings());
        using HttpMessageHandler backchannel = await issuer.CreateHandlerAsync();
        await using ExampleApp api = await StartApiAsync(backchannel);

        (int Status, string Body) answer = await CallApiAsync(api, token: null);

        answer.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
    }

    /// <summary>The API refuses a token that is right in everything but its audience.</summary>
    [Fact(DisplayName = "AC-60 guide example getting-started: the API refuses a token for another audience")]
    public async Task Should_Answer401_When_TheTokenIsForAnotherAudience()
    {
        Dictionary<string, string> settings = NewIssuerSettings();
        settings["Tokens:Audience"] = "https://billing.example.com";
        await using ExampleApp issuer = await StartIssuerAsync(settings);
        using HttpMessageHandler backchannel = await issuer.CreateHandlerAsync();
        await using ExampleApp api = await StartApiAsync(backchannel);
        string token = await GetTokenAsync(backchannel);

        (int Status, string Body) answer = await CallApiAsync(api, token);

        answer.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
    }

    /// <summary>Only the client with the right ID and the right secret gets a token.</summary>
    /// <param name="clientId">The client ID to send. Null sends a body that is not a form.</param>
    /// <param name="secret">The secret to send, <see cref="RightSecret"/> for the real one, or null for none.</param>
    [Theory]
    [MemberData(nameof(RefusedClients))]
    public async Task Should_GiveNoToken_When_TheClientIsNotKnown(string? clientId, string? secret)
    {
        await using ExampleApp issuer = await StartIssuerAsync(NewIssuerSettings());
        using HttpMessageHandler handler = await issuer.CreateHandlerAsync();
        using HttpContent body = clientId is null
            ? new StringContent("{}")
            : NewForm(clientId, secret == RightSecret ? _clientSecret : secret);

        (int Status, string Body) answer = await PostAsync(handler, body);

        answer.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
    }

    /// <summary>The published key has only its public members.</summary>
    [Fact(DisplayName = "AC-60 guide example getting-started: the issuer publishes only the public part of its key")]
    public async Task Should_PublishOnlyThePublicPart_When_TheKeysAreRead()
    {
        await using ExampleApp issuer = await StartIssuerAsync(NewIssuerSettings());

        (int Status, string Body) answer = await issuer.GetAsync($"{Issuer}/keys", _ => { });

        using var keySet = JsonDocument.Parse(answer.Body);
        keySet.RootElement.GetProperty("keys").EnumerateArray().Should().ContainSingle()
            .Which.EnumerateObject().Select(member => member.Name)
            .Should().BeEquivalentTo("kid", "alg", "use", "kty", "crv", "x", "y");
    }

    /// <summary>The issuer app does not start when a setting is missing or blank, and the error names the setting.</summary>
    /// <param name="setting">The name of the setting.</param>
    [Theory(DisplayName = "AC-60 guide example getting-started: the issuer does not start without a setting")]
    [InlineData("Tokens:Issuer")]
    [InlineData("Tokens:Audience")]
    [InlineData("Tokens:SigningKey")]
    [InlineData("Client:Id")]
    [InlineData("Client:Secret")]
    public async Task Should_NotStart_When_ASettingIsMissing(string setting)
    {
        Dictionary<string, string> without = NewIssuerSettings();
        without.Remove(setting);
        Dictionary<string, string> blank = NewIssuerSettings();
        blank[setting] = " ";

        Func<Task> startWithout = () => StartIssuerAsync(without);
        Func<Task> startBlank = () => StartIssuerAsync(blank);

        await startWithout.Should().ThrowAsync<InvalidOperationException>().WithMessage($"*{setting}*");
        await startBlank.Should().ThrowAsync<InvalidOperationException>().WithMessage($"*{setting}*");
    }

    private static TheoryDataRow<string?, string?> Row(string kind, string? clientId, string? secret) =>
        new(clientId, secret) { TestDisplayName = $"AC-60 guide example getting-started: no token for {kind}" };

    private static FormUrlEncodedContent NewForm(string clientId, string? secret)
    {
        var form = new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["client_id"] = clientId };
        if (secret is not null)
        {
            form["client_secret"] = secret;
        }

        return new FormUrlEncodedContent(form);
    }

    private static async Task<(int Status, string Body)> PostAsync(HttpMessageHandler handler, HttpContent body)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using var client = new HttpClient(handler, disposeHandler: false);
        using HttpResponseMessage answer = await client.PostAsync(new Uri($"{Issuer}/token"), body, cancellationToken);

        return ((int)answer.StatusCode, await answer.Content.ReadAsStringAsync(cancellationToken));
    }

    private static Task<(int Status, string Body)> CallApiAsync(ExampleApp api, string? token) =>
        api.GetAsync($"{Audience}/me", context =>
        {
            if (token is not null)
            {
                context.Request.Headers.Authorization = $"Bearer {token}";
            }
        });

    private static Task<ExampleApp> StartIssuerAsync(Dictionary<string, string> settings)
    {
        string[] args = [.. settings.Select(setting => $"--{setting.Key}={setting.Value}")];

        return ExampleApp.StartAsync(example => RunIssuerAsync(args, example));
    }

    private static Task<ExampleApp> StartApiAsync(HttpMessageHandler backchannel)
    {
        string[] args = [$"--Tokens:Issuer={Issuer}", $"--Tokens:Audience={Audience}"];

        return ExampleApp.StartAsync(example => RunApiAsync(args, example, backchannel));
    }

    private static async Task RunIssuerAsync(string[] args, ExampleApp example)
    {
        #region example: getting-started-issuer
        WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
        #endregion
        ExampleApp.Attach(builder);
        #region example: getting-started-issuer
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
        #endregion
        example.Attach(app);
        #region example: getting-started-issuer

        await app.RunAsync();

        // The app does not start without its settings.
        string Required(string name) => builder.Configuration[name] is { } value && !string.IsNullOrWhiteSpace(value)
            ? value
            : throw new InvalidOperationException($"The setting {name} is missing.");
        #endregion
    }

    private static async Task RunApiAsync(string[] args, ExampleApp example, HttpMessageHandler backchannel)
    {
        #region example: getting-started-api
        WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
        #endregion
        ExampleApp.Attach(builder);
        #region example: getting-started-api

        // The API reads the public keys from the issuer's address by itself. It does not start without both settings.
        builder.Services.AddHouseTokenAuthentication(options =>
        {
            options.Issuer = builder.Configuration["Tokens:Issuer"];
            options.Audience = builder.Configuration["Tokens:Audience"];
            #endregion
            options.BackchannelHttpHandler = backchannel;
            #region example: getting-started-api
        });

        // Every endpoint needs a good token, unless it says AllowAnonymous().
        builder.Services.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

        WebApplication app = builder.Build();
        app.MapGet("/me", (ClaimsPrincipal user) => user.FindFirst("sub")?.Value).RequireAuthorization();
        #endregion
        example.Attach(app);
        #region example: getting-started-api

        await app.RunAsync();
        #endregion
    }

    private async Task<string> GetTokenAsync(HttpMessageHandler handler)
    {
        using FormUrlEncodedContent form = NewForm(ClientId, _clientSecret);
        (int status, string body) = await PostAsync(handler, form);
        status.Should().Be(StatusCodes.Status200OK);
        using var answer = JsonDocument.Parse(body);

        return answer.RootElement.GetProperty("access_token").GetString()!; // The issuer always writes it as text.
    }

    /// <summary>Makes every setting of the issuer app, with a new key.</summary>
    private Dictionary<string, string> NewIssuerSettings()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        return new Dictionary<string, string>
        {
            ["Tokens:Issuer"] = Issuer,
            ["Tokens:Audience"] = Audience,
            ["Tokens:SigningKey"] = key.ExportPkcs8PrivateKeyPem(),
            ["Client:Id"] = ClientId,
            ["Client:Secret"] = _clientSecret,
        };
    }
}
