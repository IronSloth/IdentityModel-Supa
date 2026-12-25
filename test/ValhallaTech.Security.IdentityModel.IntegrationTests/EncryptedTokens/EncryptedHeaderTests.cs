using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>
/// What the header of an encrypted token must say (rows E-15 and E-16 of the plan's table, and AD-8). Apart from its
/// header, every token here is right.
/// </summary>
public class EncryptedHeaderTests
{
    private static readonly byte[] s_partyU = Encoding.UTF8.GetBytes("Alice");
    private static readonly byte[] s_partyV = Encoding.UTF8.GetBytes("Bob");

    private static readonly Dictionary<string, Action<JsonObject>> s_contentTypes = new()
    {
        ["refuses a missing cty"] = header => header.Remove("cty"),
        ["refuses a cty of at+jwt"] = header => header["cty"] = "at+jwt",
        ["refuses a cty in lowercase"] = header => header["cty"] = "jwt",
    };

    private static readonly Dictionary<string, Action<JsonObject>> s_keyIdsAndCrit = new()
    {
        ["refuses a missing kid"] = header => header.Remove("kid"),
        ["refuses an unknown kid"] = header => header["kid"] = "enc-2",
        ["refuses crit"] = header =>
        {
            header["crit"] = new JsonArray("exp");
            header["exp"] = 1;
        },
    };

    /// <summary>
    /// The key derivation has no <c>apu</c> and no <c>apv</c> in these rows, so a reader that skips them opens the token.
    /// </summary>
    private static readonly Dictionary<string, Action<JsonObject>> s_wrongParties = new()
    {
        ["refuses an apu that is a number"] = header => header["apu"] = 1,
        ["refuses an apu that is not base64url"] = header => header["apu"] = "A",
        ["refuses an apv that is a number"] = header => header["apv"] = 1,
        ["refuses an apv that is not base64url"] = header => header["apv"] = "A",
        ["refuses an apu that the key derivation left out"] = header => header["apu"] = TestEnvelope.Encode(s_partyU),
        ["refuses an apv that the key derivation left out"] = header => header["apv"] = TestEnvelope.Encode(s_partyV),
    };

    private static readonly Dictionary<string, Action<JsonObject>> s_wrongHeaders =
        s_contentTypes.Concat(s_keyIdsAndCrit).Concat(s_wrongParties).ToDictionary();

    private static readonly Dictionary<string, (byte[] PartyU, byte[] PartyV)> s_parties = new()
    {
        ["accepts a token with apu"] = (s_partyU, []),
        ["accepts a token with apv"] = ([], s_partyV),
        ["accepts a token with apu and apv"] = (s_partyU, s_partyV),
    };

    /// <summary>One case per header and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> WrongHeaders =>
    [
        .. TestRows.ForBothRoutes("E-15", s_contentTypes.Keys),
        .. TestRows.ForBothRoutes("AD-8", s_keyIdsAndCrit.Keys),
        .. TestRows.ForBothRoutes("E-16", s_wrongParties.Keys),
    ];

    /// <summary>One case per set of fields and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Parties => TestRows.ForBothRoutes("E-16", s_parties.Keys);

    /// <summary>One case per route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> PaddedRows =>
        TestRows.ForBothRoutes("E-16", ["refuses an apu with padding"]);

    /// <summary>One case per route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> NoKeyRows =>
        TestRows.ForBothRoutes("E-15", ["refuses an encrypted token when no decryption key is set"]);

    /// <summary>A header that leaves out or changes what is required is refused.</summary>
    [Theory]
    [MemberData(nameof(WrongHeaders))]
    public async Task Should_RefuseTheToken_When_ItsHeaderIsWrong(string row, Route route)
    {
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        string token = new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId)
        {
            ChangeHeader = s_wrongHeaders[row],
        }.Seal(scenario.GoodToken());

        await checker.ShouldRefuseAsync(token, row);
    }

    /// <summary>Both fields go into the key derivation, so the token opens only when the library uses them.</summary>
    [Theory]
    [MemberData(nameof(Parties))]
    public async Task Should_AcceptTheToken_When_ThePartiesWentIntoTheKeyDerivation(string row, Route route)
    {
        (byte[] partyU, byte[] partyV) = s_parties[row];
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        string token = new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId)
        {
            PartyUInfo = partyU,
            PartyVInfo = partyV,
        }.Seal(scenario.GoodToken());

        await checker.ShouldAcceptAsync(token, row);
    }

    /// <summary>
    /// RFC 7515 leaves out the padding of base64url. The key derivation used the bytes that a lenient reader finds.
    /// </summary>
    [Theory]
    [MemberData(nameof(PaddedRows))]
    public async Task Should_RefuseTheToken_When_ApuHasPadding(string row, Route route)
    {
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        string token = new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId)
        {
            PartyUInfo = "A"u8.ToArray(),
            ChangeHeader = header => header["apu"] = "QQ==",
        }.Seal(scenario.GoodToken());

        await checker.ShouldRefuseAsync(token, row);
    }

    /// <summary>An API with a decryption key accepts the token, and one without refuses it.</summary>
    [Theory]
    [MemberData(nameof(NoKeyRows))]
    public async Task Should_RefuseTheToken_When_NoDecryptionKeyIsSet(string row, Route route)
    {
        await using var scenario = new EncryptedScenario();
        await scenario.StartAsync(route);
        EncryptedTokenChecker withoutKey = await scenario.StartWithoutControlAsync(route, scenario.Signed.Configure);
        await withoutKey.ShouldAcceptAsync(scenario.GoodToken(), "the good signed token as the control");

        await withoutKey.ShouldRefuseAsync(scenario.GoodEncryptedToken(), row);
    }
}
