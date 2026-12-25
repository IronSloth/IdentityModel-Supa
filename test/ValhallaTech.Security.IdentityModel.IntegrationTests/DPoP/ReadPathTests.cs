using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>A proof counts for the path that the server reads. These tests use a real Kestrel server.</summary>
public class ReadPathTests
{
    private const string Origin = "http://api.test";

    /// <summary>A path with a space at its end is another path, in the request and in the proof.</summary>
    /// <param name="path">The path without the space.</param>
    [Theory(DisplayName = "DPoP on Kestrel: keeps a path apart from the one with a space at its end")]
    [InlineData("/users/7")]
    [InlineData("/users/%C3%A9")]
    [InlineData("/users/%C3%A9/x")]
    [InlineData("/users/a%41")]
    [InlineData("/users/a%2Db")]
    [InlineData("/users/a%5Fb")]
    [InlineData("/users/a%7Eb")]
    public async Task Should_AcceptOnlyTheSamePath_When_OneHasASpaceAtItsEnd(string path)
    {
        string withSpace = path + "%20";
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);
        var caller = new DPoPCaller(scenario);

        await api.ShouldAnswerAsync(caller, path, Origin + path, isAccepted: true);
        await api.ShouldAnswerAsync(caller, withSpace, Origin + withSpace, isAccepted: true);
        await api.ShouldAnswerAsync(caller, withSpace, Origin + path, isAccepted: false);
        await api.ShouldAnswerAsync(caller, path, Origin + withSpace, isAccepted: false);
    }

    /// <summary>The server reads both texts as one path, so a proof for the one counts for the other.</summary>
    /// <param name="first">One way to write the path.</param>
    /// <param name="second">Another way to write it.</param>
    [Theory(DisplayName = "DPoP on Kestrel: accepts a proof for the same path in another encoding")]
    [InlineData("/users/%c3%a9", "/users/%C3%A9")]
    [InlineData("/users/%41", "/users/A")]
    [InlineData("/users/a%7eb", "/users/a~b")]
    [InlineData("/users/%c3%a9%20", "/users/%C3%A9%20")]
    public async Task Should_AcceptTheProof_When_TheServerReadsTheSamePath(string first, string second)
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);
        var caller = new DPoPCaller(scenario);

        await api.ShouldAnswerAsync(caller, first, Origin + second, isAccepted: true);
        await api.ShouldAnswerAsync(caller, second, Origin + first, isAccepted: true);
    }
}
