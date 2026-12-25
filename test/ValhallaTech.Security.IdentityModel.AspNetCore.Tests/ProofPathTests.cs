using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Unit tests of <see cref="DPoPProofStep"/> for the path in the proof's <c>htu</c>.</summary>
public sealed class ProofPathTests : IDisposable
{
    private const string Origin = "https://api.test";

    private static readonly string[] s_paths =
        ["/users/7", "/users/%C3%A9", "/users/a%41", "/users/a%2Db", "/users/a%5Fb", "/users/a%7Eb/x", "/users/a%2Fb"];

    private static readonly string[] s_pieces =
        ["%20", "%20%20", "%09", "%2E", "%2F", "%2f", "%25", "%C2%A0", "%C3", "%41", "A", ".", "/", "/.", ";", "+"];

    private readonly ProofScenario _scenario = new();

    /// <inheritdoc/>
    public void Dispose() => _scenario.Dispose();

    /// <summary>The path comes from the text of <c>htu</c>, without its query and its fragment.</summary>
    /// <param name="named">The address in the proof.</param>
    /// <param name="target">The target of the request.</param>
    [Theory(DisplayName = "DPoPProofStep: accepts an htu whose path is the one of the request")]
    [InlineData("https://api.test/me", "/me")]
    [InlineData("HTTPS://API.test:443/me", "/me")]
    [InlineData("https://api.test/me?a=/b", "/me")]
    [InlineData("https://api.test/me#a", "/me")]
    [InlineData("https://api.test/me#a?b#c", "/me")]
    [InlineData("https://api.test", "/")]
    [InlineData("https://api.test?a", "/")]
    [InlineData("https://api.test/a/../me", "/a/../me")]
    [InlineData("https://api.test/me%20", "/me%20")]
    public async Task Should_AcceptTheProof_When_ItNamesThePath(string named, string target)
    {
        DPoPProofResult result = await CheckAsync(_scenario.NewStep(), $"\"{named}\"", target);

        result.Should().Be(new DPoPProofResult(DPoPProofOutcome.Accepted, null));
    }

    /// <summary>
    /// The path is not written as an address must have it, or in another way than in the request. That is a normal refusal, and
    /// never an exception.
    /// </summary>
    /// <param name="htu">The JSON text of the <c>htu</c>.</param>
    /// <param name="target">The target of the request.</param>
    [Theory(DisplayName = "DPoPProofStep: refuses an htu without the path of the request")]
    [InlineData("\"https://api.test/me \"", "/me")]
    [InlineData("\" https://api.test/me\"", "/me")]
    [InlineData("\"https:\\\\\\\\api.test\\\\me\"", "/me")]
    [InlineData("\"https://api.test\\\\me\"", "/me")]
    [InlineData("\"https://api.test/a/../me\"", "/me")]
    [InlineData("\"https://api.test/caf\u00e9\"", "/caf%C3%A9")]
    [InlineData("\"https://api.test/me#\\ud800\"", "/me")]
    [InlineData("[\"https://api.test/me\"]", "/me")]
    [InlineData("\"/me\"", "/me")]
    [InlineData("\"https://api.test/%00\"", "/me")]
    public async Task Should_RefuseTheProof_When_ItDoesNotNameThePath(string htu, string target)
    {
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);

        DPoPProofResult result = await CheckAsync(step, htu, target);

        result.Outcome.Should().Be(DPoPProofOutcome.ProofRefused);
        _scenario.Record.Calls.Should().ContainSingle("only the control was recorded");
    }

    /// <summary>A null character cannot be decoded, also when the request and the proof have the same path.</summary>
    [Fact(DisplayName = "DPoPProofStep: refuses a proof for a path with a null character")]
    public async Task Should_RefuseTheProof_When_BothPathsHaveANullCharacter()
    {
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).WithClaim("htu", $"{Origin}/%00").SignedBy(_scenario.Caller);

        DPoPProofResult result = await _scenario.CheckAsync(
            _scenario.NewStep(),
            token,
            proof,
            request => request.Path = "/\0");

        ProofScenario.ShouldRefuse(result, DPoPProofOutcome.ProofRefused, token, proof);
    }

    /// <summary>Changes each path in one place, and uses a proof for the one path at the other, both ways.</summary>
    [Fact(DisplayName = "DPoPProofStep: accepts a proof for a path with one change only when it reads the same")]
    public async Task Should_HaveOneReading_When_AProofCountsForAChangedPath()
    {
        (string Sent, string Named)[] pairs =
        [
            .. from path in s_paths
               from changed in ChangesOf(path)
               where IsSameForThePackage(path, changed) // The package itself refuses the others.
               from pair in new[] { (path, changed), (changed, path) }
               select pair,
        ];
        DPoPProofStep step = _scenario.NewStep();
        List<(string Sent, string Named)> accepted = [];
        foreach ((string sent, string named) in pairs)
        {
            DPoPProofResult result = await CheckAsync(step, $"\"{Origin}{named}\"", sent);
            if (result.Outcome == DPoPProofOutcome.Accepted)
            {
                accepted.Add((sent, named));
            }
        }

        pairs.Should().Contain([("/users/%C3%A9", "/users/%C3%A9%20"), ("/users/a%41%20", "/users/a%41")]);
        accepted.Should().Contain([("/users/7", "/user%73/7"), ("/user%73/7", "/users/7")])
            .And.OnlyContain(pair => Read(pair.Sent) == Read(pair.Named));
    }

    /// <summary>Puts each piece at each place of a path, and encodes each character, without changing an encoded one.</summary>
    private static IEnumerable<string> ChangesOf(string path)
    {
        for (int place = 1; place <= path.Length; place++)
        {
            if (path[Math.Max(0, place - 2)..place].Contains('%'))
            {
                continue;
            }

            foreach (string piece in s_pieces)
            {
                yield return path.Insert(place, piece);
            }

            if (place < path.Length && path[place] != '%')
            {
                yield return $"{path[..place]}%{(int)path[place]:X2}{path[(place + 1)..]}";
            }
        }
    }

    /// <summary>Compares two paths as the DPoP package does.</summary>
    private static bool IsSameForThePackage(string first, string second) => Uri.Compare(
        new Uri(Origin + first),
        new Uri(Origin + second),
        UriComponents.Path,
        UriFormat.SafeUnescaped,
        StringComparison.Ordinal) == 0;

    /// <summary>Decodes a path without ASP.NET Core. An encoded slash stays as it was sent.</summary>
    private static string Read(string path) => Uri.UnescapeDataString(
        path.Replace("%2F", "%252F", StringComparison.Ordinal).Replace("%2f", "%252f", StringComparison.Ordinal));

    /// <summary>Asks the step about a request with a target, and a proof with any JSON text as its <c>htu</c>.</summary>
    private Task<DPoPProofResult> CheckAsync(DPoPProofStep step, string htu, string target)
    {
        string token = _scenario.NewToken();
        ProofDraft good = _scenario.NewProof(token);
        good.Claims.Remove("htu");
        string claims = $"{good.Claims.ToJsonString()[..^1]},\"htu\":{htu}}}";
        string proof = ProofDraft.Sign(good.Header.ToJsonString(), claims, _scenario.Caller);

        return _scenario.CheckAsync(step, token, proof, request =>
        {
            request.Path = PathString.FromUriComponent(target);
            request.HttpContext.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget = target;
        });
    }
}
