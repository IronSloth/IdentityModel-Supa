using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests the error of an encrypted token. One that does not open always has the same error. Once it opened, the error is
/// that of the token inside, and an encrypted token inside has an error of its own.
/// </summary>
public sealed class EncryptedTokenErrorTests : IDisposable
{
    private const string DecryptionError = "The token could not be decrypted.";
    private const int LongestToken = 250_000;

    /// <summary>Tokens of 5 parts that the form check refuses.</summary>
    private static readonly Dictionary<string, Func<EncryptedTokenErrorTests, string>> s_wrongForms = new()
    {
        ["zip"] = test => test.Seal(test.Good(), header => header["zip"] = "DEF"),
        ["crit"] = test => test.Seal(test.Good(), header => header["crit"] = new JsonArray("exp")),
        ["a name that is there twice"] = _ => $"{TestToken.Encode("""{"alg":"A","alg":"A"}""")}.AAAA.AAAA.AAAA.AAAA",
        ["a header that is not base64url"] = _ => "A.AAAA.AAAA.AAAA.AAAA",
        ["an empty header"] = _ => "....",
        ["a character that is not allowed"] = test => $"{test.Seal(test.Good())}=",
        ["more characters than a token may have"] = test =>
            $"{test.Seal(test.Good())}{new string('A', LongestToken)}",
    };

    /// <summary>Texts that are refused in the same way inside an encrypted token as alone.</summary>
    private static readonly Dictionary<string, Func<EncryptedTokenErrorTests, string>> s_wrongContents = new()
    {
        ["a token that ended"] = test => test.Sign(claims: claims => claims["exp"] = Noon - 61),
        ["a token without exp"] = test => test.Sign(claims: claims => claims.Remove("exp")),
        ["a token whose exp is a text"] = test => test.Sign(claims: claims => claims["exp"] = "1"),
        ["a token for another audience"] = test => test.Sign(claims: claims => claims["aud"] = "https://other.test"),
        ["a token of an issuer that is not trusted"] = test => test.Sign(claims: claims => claims["iss"] = "https://x.test"),
        ["a token of another type"] = test => test.Sign(header => header["typ"] = "JWT"),
        ["a token with an unknown kid"] = test => test.Sign(header => header["kid"] = "k2"),
        ["a token with another alg"] = test => test.Sign(header => header["alg"] = "ES512"),
        ["a token with alg none"] = test => test.Sign(header => header["alg"] = "none"),
        ["a token with crit"] = test => test.Sign(header => header["crit"] = new JsonArray("exp")),
        ["a token with a changed signature"] = test =>
        {
            string good = test.Good();

            return good[..^1] + (good[^1] == 'A' ? 'B' : 'A');
        },
        ["a token without its signature"] = test => test.Good()[..^128],
        ["the claims alone"] = _ => """{"sub":"user-1"}""",
        ["two parts"] = _ => "e30.e30",
        ["nothing"] = _ => string.Empty,
        ["text that is not ASCII"] = _ => "\u00e9.\u00e9.\u00e9",
    };

    private readonly ECDiffieHellman _apiKey = TestEncryption.NewP384();
    private readonly ECDsa _issuerKey = TestKeys.NewP384();
    private readonly DecryptionKey _decryptionKey;
    private readonly TokenValidatorOptions _options;

    /// <summary>Makes the keys and the settings.</summary>
    public EncryptedTokenErrorTests()
    {
        _decryptionKey = DecryptionKey.FromECDiffieHellman(_apiKey, "enc-1");
        _options = new TokenValidatorOptions
        {
            Issuer = TestToken.Issuer,
            Audience = TestToken.Audience,
            IssuerKeys = { TestKeys.Public(_issuerKey, "k1", SigningAlgorithms.ES384).ToJsonWebKey() },
            DecryptionKeys = { _decryptionKey },
        };
    }

    /// <summary>One row for each wrong form.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongForms => TestRows.Named(s_wrongForms.Keys);

    /// <summary>One row for each wrong content.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongContents => TestRows.Named(s_wrongContents.Keys);

    private static long Noon => TestClock.s_noon.ToUnixTimeSeconds();

    /// <summary>The form check of a token of 5 parts gives the error of every other failure.</summary>
    [Theory(DisplayName = "Encrypted token error: is the one for decryption when the form is wrong by")]
    [MemberData(nameof(WrongForms))]
    public async Task Should_GiveTheOneError_When_TheFormIsWrong(string name)
    {
        TokenValidator validator = NewValidator();
        (await CheckAsync(validator, Seal(Good()))).IsValid.Should().BeTrue("the right token is the control");
        string token = s_wrongForms[name](this);
        token.Split('.').Should().HaveCount(5);
        TokenFormCheck.TryRead(token, out _, out _).Should().BeFalse("the form check itself refuses it");

        TokenCheckResult result = await CheckAsync(validator, token);

        result.IsValid.Should().BeFalse();
        result.Error.Should().Be(DecryptionError);
    }

    /// <summary>The app learns the same about a token inside as about one that arrives alone.</summary>
    [Theory(DisplayName = "Encrypted token error: is the same inside as alone for")]
    [MemberData(nameof(WrongContents))]
    public async Task Should_GiveTheErrorOfTheTokenInside_When_TheContentIsRefused(string name)
    {
        TokenValidator validator = NewValidator();
        (await CheckAsync(validator, Good())).IsValid.Should().BeTrue("the right token is the control");
        string content = s_wrongContents[name](this);
        TokenCheckResult alone = await CheckAsync(validator, content);
        alone.IsValid.Should().BeFalse();

        TokenCheckResult inside = await CheckAsync(validator, Seal(content));

        inside.IsValid.Should().BeFalse();
        inside.Identity.Should().BeNull();
        inside.Error.Should().Be(alone.Error).And.NotBe(DecryptionError);
    }

    /// <summary>An encrypted token holds a signed one. A second encrypted token inside is not opened.</summary>
    [Fact(DisplayName = "Encrypted token error: says that an encrypted token holds another one")]
    public async Task Should_SayWhatIsInside_When_AnotherEncryptedTokenIsInside()
    {
        const string Expected = "The encrypted token holds another encrypted token, and only a signed one is allowed.";
        TokenValidator validator = NewValidator();
        string inner = Seal(Good());
        (await CheckAsync(validator, inner)).IsValid.Should().BeTrue("the token inside alone is the control");

        TokenCheckResult nested = await CheckAsync(validator, Seal(inner));
        TokenCheckResult malformed = await CheckAsync(validator, Seal("...."));

        nested.IsValid.Should().BeFalse();
        nested.Identity.Should().BeNull();
        nested.Error.Should().Be(Expected);
        malformed.Error.Should().Be(Expected, "the outer token opened here too");
    }

    /// <summary>The validator copies its settings when it is built.</summary>
    [Fact(DisplayName = "TokenValidator: a later change of the decryption keys has no effect")]
    public async Task Should_KeepTheKeys_When_TheSettingsChangeLater()
    {
        using ECDiffieHellman later = TestEncryption.NewP384();
        using var laterKey = DecryptionKey.FromECDiffieHellman(later, "enc-2");
        TokenValidator validator = NewValidator();
        _options.DecryptionKeys.Clear();
        _options.DecryptionKeys.Add(laterKey);

        (await CheckAsync(validator, Seal(Good()))).IsValid.Should().BeTrue();
        (await CheckAsync(validator, TestEncryption.Seal(later, "enc-2", Good()))).Error.Should().Be(DecryptionError);
        (await CheckAsync(NewValidator(), TestEncryption.Seal(later, "enc-2", Good()))).IsValid.Should().BeTrue();
    }

    /// <summary>
    /// The API's log needs the issuer, and an encrypted token shows it only once it is open. The text is the one of the
    /// app's settings, and not the one that was read from the token.
    /// </summary>
    [Fact(DisplayName = "TokenValidator: a result names the issuer whose rules checked the token")]
    public async Task Should_NameTheIssuer_When_ItsRulesCheckedTheToken()
    {
        TokenValidator validator = NewValidator();

        (await CheckAsync(validator, Seal(Good()))).Issuer.Should().BeSameAs(_options.Issuer);
        (await CheckAsync(validator, Seal(Sign(header => header["kid"] = "k2")))).Issuer.Should().Be(TestToken.Issuer);
        (await CheckAsync(validator, Seal(Sign(claims: claims => claims["iss"] = "https://x.test")))).Issuer.Should().BeNull();
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _decryptionKey.Dispose();
        _apiKey.Dispose();
        _issuerKey.Dispose();
    }

    private static Task<TokenCheckResult> CheckAsync(TokenValidator validator, string token) =>
        validator.CheckAsync(token, TestContext.Current.CancellationToken);

    private TokenValidator NewValidator() => new(_options, new TestClock(TestClock.s_noon));

    private string Good() => Sign();

    private string Seal(string content, Action<JsonObject>? changeHeader = null) =>
        TestEncryption.Seal(_apiKey, "enc-1", content, changeHeader);

    /// <summary>Signs a token that is right in every way but the changes.</summary>
    private string Sign(Action<JsonObject>? header = null, Action<JsonObject>? claims = null)
    {
        var headerJson = new JsonObject { ["alg"] = "ES384", ["typ"] = "at+jwt", ["kid"] = "k1" };
        var claimsJson = new JsonObject
        {
            ["iss"] = TestToken.Issuer,
            ["aud"] = TestToken.Audience,
            ["sub"] = "user-1",
            ["exp"] = Noon + 600,
        };
        header?.Invoke(headerJson);
        claims?.Invoke(claimsJson);
        string content = $"{TestToken.Encode(headerJson.ToJsonString())}.{TestToken.Encode(claimsJson.ToJsonString())}";
        byte[] signature = _issuerKey.SignData(Encoding.ASCII.GetBytes(content), HashAlgorithmName.SHA384);

        return $"{content}.{TestKeys.Encode(signature)}";
    }
}
