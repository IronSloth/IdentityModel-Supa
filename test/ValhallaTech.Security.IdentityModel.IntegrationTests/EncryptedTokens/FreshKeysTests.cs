using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using AwesomeAssertions.Execution;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>AC-20: content keys and IVs never repeat.</summary>
[Trait("AC", "AC-20")]
public class FreshKeysTests
{
    private const int Tasks = 8;
    private const int TokensPerTask = 1_250;

    /// <summary>10,000 tokens with the same claims have 10,000 content keys, IVs and sender keys.</summary>
    [Fact(DisplayName = "AC-20 T-9: 10000 tokens from 8 tasks repeat no content key and no IV and no epk")]
    public async Task Should_RepeatNothing_When_ManyTokensAreMadeAtOnce()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using var apiKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        ECParameters privateKey = apiKey.ExportParameters(includePrivateParameters: true);
        using ECDiffieHellmanPublicKey publicKey = apiKey.PublicKey;
        var recipient = EncryptionKey.FromECDiffieHellman(publicKey, EncryptedScenario.KeyId);
        using var signingKey = SigningKey.Generate();
        var creator = new TokenCreator(new TokenCreatorOptions { Issuer = TokenScenario.Issuer, SigningKey = signingKey });

        string[][] made = await Task.WhenAll(Enumerable.Range(0, Tasks).Select(
            _ => Task.Run(() => MakeTokensAsync(creator, recipient, cancellationToken), cancellationToken)));

        string[] tokens = [.. made.SelectMany(some => some)];
        tokens.Count(token => token.Split('.') is [not "", not "", not "", not "", not ""])
            .Should().Be(Tasks * TokensPerTask, "every token has 5 parts with something in them");
        string[][] contentKeys = await Task.WhenAll(made.Select(
            some => Task.Run(() => ReadContentKeys(some, privateKey), cancellationToken)));
        using (new AssertionScope())
        {
            contentKeys.SelectMany(some => some).Distinct().Count().Should().Be(Tasks * TokensPerTask, "of the content keys");
            tokens.Select(token => token.Split('.')[2]).Distinct().Count().Should().Be(Tasks * TokensPerTask, "of the IVs");
            tokens.Select(token => TestToken.ReadHeader(token).GetProperty("epk").GetRawText()).Distinct().Count()
                .Should().Be(Tasks * TokensPerTask, "of the sender keys");
            tokens.Select(token => TestToken.ReadPart(token, 2).Length).Distinct().Should().Equal(12);
        }
    }

    private static async Task<string[]> MakeTokensAsync(
        TokenCreator creator,
        EncryptionKey recipient,
        CancellationToken cancellationToken)
    {
        var tokens = new List<string>(TokensPerTask);
        while (tokens.Count < TokensPerTask)
        {
            tokens.Add(await creator.CreateEncryptedAsync(
                new TokenDescription { Audience = TokenScenario.Audience, Subject = TokenScenario.Subject },
                recipient,
                cancellationToken));
        }

        return [.. tokens];
    }

    /// <summary>Each task opens its tokens with a key object of its own, because .NET does not let threads share one.</summary>
    private static string[] ReadContentKeys(string[] tokens, ECParameters privateKey)
    {
        using var key = ECDiffieHellman.Create(privateKey);

        return [.. tokens.Select(token => Convert.ToHexString(TestEnvelope.Open(token, key).ContentKey))];
    }
}
