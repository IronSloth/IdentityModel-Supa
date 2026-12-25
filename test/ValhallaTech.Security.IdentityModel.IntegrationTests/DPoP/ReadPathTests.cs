using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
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

    /// <summary>The target is a whole address, and the server reads its path as it reads the path alone.</summary>
    /// <param name="path">The path.</param>
    [Theory(DisplayName = "DPoP on Kestrel: accepts a proof for a whole address in the first line")]
    [InlineData("/")]
    [InlineData("/users/7")]
    [InlineData("/users/7%20")]
    [InlineData("/users/a%40b")]
    [InlineData("/users/a%20b")]
    [InlineData("/users/caf%C3%A9")]
    public async Task Should_AcceptTheProof_When_TheTargetIsAWholeAddress(string path)
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);

        await api.ShouldAnswerAsync(new DPoPCaller(scenario), $"{Origin}{path}?q=1", Origin + path, isAccepted: true);
    }

    /// <summary>
    /// Kestrel can read the path of a whole address in another way than the same path alone. The test asks the server which
    /// path it has, because that can differ between its versions.
    /// </summary>
    /// <param name="path">The path in the request and in the proof.</param>
    /// <param name="decoded">The path as the server reads it when it is sent alone.</param>
    /// <param name="other">Another path, which a proof never names for this request.</param>
    [Theory(DisplayName = "DPoP on Kestrel: accepts a proof for a whole address only when the server has the same path")]
    [InlineData("/users/%C3%A9%20", "/users/\u00e9 ", "/users/%C3%A9")]
    [InlineData("/users/a%41%20", "/users/aA ", "/users/a%41")]
    [InlineData("/users/7|", "/users/7|", "/users/7")]
    [InlineData("/users/a%2Fb", "/users/a%2Fb", "/users/a/b")]
    public async Task Should_FollowTheServer_When_TheTargetIsAWholeAddress(string path, string decoded, string other)
    {
        string? known = null;
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario, app =>
        {
            app.Use((context, next) =>
            {
                known = context.Request.Path.Value;

                return next(context);
            });
            KestrelApi.AddSignIn(app);
        });
        var caller = new DPoPCaller(scenario);
        await api.ShouldAnswerAsync(caller, path, Origin + path, isAccepted: true);
        known.Should().Be(decoded);

        await api.ShouldAnswerAsync(caller, Origin + path, Origin + other, isAccepted: false);

        await api.ShouldAnswerAsync(caller, Origin + path, Origin + path, isAccepted: known == decoded);
    }

    /// <summary>With a base, the path has no dot segments left, so a proof for a path that was sent with them is refused.</summary>
    [Fact(DisplayName = "DPoP on Kestrel: refuses a proof with dot segments when the app has a path base")]
    public async Task Should_RefuseTheProof_When_ThePathHasDotSegmentsAndABase()
    {
        const string Dots = "/base/users/../7";
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario, app =>
        {
            app.UsePathBase("/base");
            KestrelApi.AddSignIn(app);
        });
        var caller = new DPoPCaller(scenario);
        await api.ShouldAnswerAsync(caller, "/users/../7", $"{Origin}/users/../7", isAccepted: true);
        await api.ShouldAnswerAsync(caller, "/base/7", $"{Origin}/base/7", isAccepted: true);

        await api.ShouldAnswerAsync(caller, Dots, Origin + Dots, isAccepted: false);
    }
}
