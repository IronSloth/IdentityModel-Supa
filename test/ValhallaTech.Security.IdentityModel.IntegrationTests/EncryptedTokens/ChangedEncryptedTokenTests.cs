using System;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>AC-21: a changed encrypted token is refused.</summary>
[Trait("AC", "AC-21")]
public class ChangedEncryptedTokenTests
{
    private const string TypeInHeader = "\"typ\":\"JWT\"";

    private static readonly Dictionary<string, Func<string, string>> s_rows = new()
    {
        // JWT becomes JWU. The header is still right in every other way.
        ["refuses a header with one bit changed"] = token => ChangePart(token, 0, header =>
        {
            int last = Encoding.UTF8.GetString(header).IndexOf(TypeInHeader, StringComparison.Ordinal) + TypeInHeader.Length - 2;
            header[last] ^= 1;

            return header;
        }),
        ["refuses an encrypted key with one bit changed"] = token => ChangePart(token, 1, FlipOneBit),
        ["refuses an IV with one bit changed"] = token => ChangePart(token, 2, FlipOneBit),
        ["refuses a ciphertext with one bit changed"] = token => ChangePart(token, 3, FlipOneBit),
        ["refuses a tag with one bit changed"] = token => ChangePart(token, 4, FlipOneBit),
        ["refuses a tag cut to 12 bytes"] = token => ChangePart(token, 4, tag => tag[..12]),
        ["refuses a tag cut to 0 bytes"] = token => ChangePart(token, 4, _ => []),
    };

    /// <summary>One case per change and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-21 T-9", s_rows.Keys);

    /// <summary>The token is accepted as it was made, and refused after the change.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_RefuseTheToken_When_OnePartIsChanged(string row, Route route)
    {
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        string token = new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId)
        {
            ChangeHeader = header => header["typ"] = "JWT",
        }.Seal(scenario.GoodToken());
        await checker.ShouldAcceptAsync(token, "the token before the change");

        await checker.ShouldRefuseAsync(s_rows[row](token), row);
    }

    private static byte[] FlipOneBit(byte[] part)
    {
        part[part.Length / 2] ^= 1;

        return part;
    }

    private static string ChangePart(string token, int index, Func<byte[], byte[]> change)
    {
        string[] parts = token.Split('.');
        parts[index] = TestEnvelope.Encode(change(TestToken.ReadPart(token, index)));

        return string.Join('.', parts);
    }
}
