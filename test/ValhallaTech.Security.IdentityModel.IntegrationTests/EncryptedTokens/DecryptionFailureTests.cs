using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using AwesomeAssertions.Execution;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>AC-25: every decryption failure looks the same.</summary>
[Trait("AC", "AC-25")]
public class DecryptionFailureTests
{
    private static readonly Dictionary<string, Func<EncryptedScenario, string>> s_failures = new()
    {
        ["a changed encrypted key"] = scenario => ChangePart(scenario.GoodEncryptedToken(), 1, FlipOneBit),
        ["an encrypted key of the wrong length"] = scenario =>
            ChangePart(scenario.GoodEncryptedToken(), 1, key => key[..^8]),
        ["a changed tag"] = scenario => ChangePart(scenario.GoodEncryptedToken(), 4, FlipOneBit),
        ["a changed ciphertext"] = scenario => ChangePart(scenario.GoodEncryptedToken(), 3, FlipOneBit),
        ["an epk that is not on the curve"] = scenario =>
            new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId) { ChangeHeader = MoveOffCurve }
                .Seal(scenario.GoodToken()),
        ["alg RSA1_5"] = scenario =>
            new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId) { Algorithm = "RSA1_5" }.Seal(scenario.GoodToken()),
        ["another recipient"] = scenario =>
        {
            using var other = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);

            return new TestEnvelope(other, "enc-other").Seal(scenario.GoodToken());
        },
    };

    /// <summary>In direct use, every failure gives the same result in every property.</summary>
    [Fact(DisplayName = "AC-25 T-13: 7 decryption failures give the same result (direct use)")]
    public async Task Should_GiveTheSameResult_When_DecryptionFailsInDirectUse()
    {
        await using var scenario = new EncryptedScenario();
        await scenario.StartAsync(Route.Direct);
        var options = new TokenValidatorOptions();
        scenario.Configure(options);
        var validator = new TokenValidator(options, scenario.Signed.Clock);

        using var scope = new AssertionScope();
        foreach ((string failure, Func<EncryptedScenario, string> makeToken) in s_failures)
        {
            TokenCheckResult result =
                await validator.CheckAsync(makeToken(scenario), TestContext.Current.CancellationToken);

            result.Should().BeEquivalentTo(
                new
                {
                    IsValid = false,
                    Identity = (object?)null,
                    Error = EncryptedTokenChecker.Refusal,
                    IssuerUnavailable = false,
                },
                "this was checked: {0}",
                failure);
        }
    }

    /// <summary>Through the API, every failure gives the same status, body and headers.</summary>
    [Fact(DisplayName = "AC-25 T-13: 7 decryption failures give the same answer (API)")]
    public async Task Should_GiveTheSameAnswer_When_DecryptionFailsThroughTheApi()
    {
        await using var scenario = new EncryptedScenario();
        await using WebApplication app = await AppHost.StartAsync(
            services =>
            {
                services.AddSingleton<TimeProvider>(scenario.Signed.Clock);
                services.AddHouseTokenAuthentication(scenario.Configure);
            },
            app => app.MapGet("/me", () => TokenScenario.Subject).RequireAuthorization());
        string accepted = await AskAsync(app, scenario.GoodEncryptedToken());
        accepted.Should().StartWith("200 ", "the good encrypted token is the control");

        var answers = new Dictionary<string, string>();
        foreach ((string failure, Func<EncryptedScenario, string> makeToken) in s_failures)
        {
            answers[failure] = await AskAsync(app, makeToken(scenario));
        }

        string expected = answers.Values.First();
        expected.Should().StartWith("401 ");
        answers.Values.Should().HaveCount(7).And.AllBe(expected);
    }

    /// <summary>Sends a token, and writes the status, every header but <c>Date</c>, and the body as one text.</summary>
    private static async Task<string> AskAsync(WebApplication app, string token)
    {
        HttpContext context = await app.GetTestServer().SendAsync(
            request =>
            {
                request.Request.Method = HttpMethods.Get;
                request.Request.Path = "/me";
                request.Request.Headers.Authorization = $"Bearer {token}";
            },
            TestContext.Current.CancellationToken);
        using var reader = new StreamReader(context.Response.Body);
        string body = await reader.ReadToEndAsync(TestContext.Current.CancellationToken);
        IEnumerable<string> headers = context.Response.Headers
            .Where(header => !header.Key.Equals("Date", StringComparison.OrdinalIgnoreCase))
            .OrderBy(header => header.Key, StringComparer.Ordinal)
            .Select(header => $"{header.Key}: {header.Value}");

        return $"{context.Response.StatusCode} [{string.Join(" | ", headers)}] {body}";
    }

    private static void MoveOffCurve(JsonObject header)
    {
        JsonNode epk = header["epk"]!; // The house key wrap always writes it.
        epk["y"] = epk["x"]!.DeepClone();
    }

    private static byte[] FlipOneBit(byte[] part)
    {
        part[0] ^= 1;

        return part;
    }

    private static string ChangePart(string token, int index, Func<byte[], byte[]> change)
    {
        string[] parts = token.Split('.');
        parts[index] = TestEnvelope.Encode(change(TestToken.ReadPart(token, index)));

        return string.Join('.', parts);
    }
}
