using System;
using System.Linq;
using System.Net.Http;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests two texts that an app gets for a key in OpenBao: the error of a failed connection, and a public key.</summary>
public class OpenBaoOutputTests
{
    /// <summary>The error says what kind of failure it was, and nothing from the text of the failure.</summary>
    [Fact(DisplayName = "OpenBao output: names the kind of a failed connection and not its text")]
    public async Task Should_NameTheKind_When_TheConnectionFails()
    {
        const string Text = "The text of the failure.";
        using var openBao = new VersionedOpenBao();
        openBao.OnAnswer = (_, _, _) => throw new HttpRequestException(HttpRequestError.ConnectionError, Text);
        using var key = new OpenBaoSigningKey(openBao.NewOptions());

        Func<Task> act = async () => await key.ExportPublicJwkAsync(TestContext.Current.CancellationToken);

        (await act.Should().ThrowAsync<InvalidOperationException>()).Which.ToString()
            .Should().Contain($"({nameof(HttpRequestError.ConnectionError)})").And.NotContain(Text);
    }

    /// <summary>A published key says that it is for signatures, alone and in a key set.</summary>
    [Theory(DisplayName = "OpenBao output: a published key has the use sig for")]
    [InlineData(SigningAlgorithms.ES384, Label = "ES384")]
    [InlineData(SigningAlgorithms.MLDsa65, Label = "ML-DSA-65")]
    public async Task Should_SayThatItIsForSignatures_When_AKeyIsPublished(string algorithm)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var openBao = new VersionedOpenBao { LatestVersion = 2 };
        openBao.ReplaceKey(algorithm);
        using var key = new OpenBaoSigningKey(openBao.NewOptions());

        var alone = JsonNode.Parse(await key.ExportPublicJwkAsync(ct));
        JsonArray? inASet = JsonNode.Parse(await TokenKey.ExportPublicKeySetAsync([key], ct))?["keys"]?.AsArray();

        ((string?)alone?["use"]).Should().Be("sig");
        (inASet?.Select(jwk => (string?)jwk?["use"])).Should().Equal("sig", "sig");
    }
}
