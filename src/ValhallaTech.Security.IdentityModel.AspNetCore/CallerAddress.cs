using System;
using System.Buffers;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>Reads the address that the caller of a request used, which is the one that a DPoP proof has to name.</summary>
internal static class CallerAddress
{
    /// <summary>
    /// The characters that a path may have as it was sent: printable ASCII, without the two that <see cref="Uri"/> reads in
    /// another way than a server does. For <see cref="Uri"/>, a backslash is a slash, and a number sign ends the path.
    /// </summary>
    private static readonly SearchValues<char> s_pathCharacters = SearchValues.Create(
        "!\"$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~");

    /// <summary>
    /// Reads the address, without the query. The scheme and the host are those of the request, so the app must allow only its
    /// own host names, and set up forwarded headers behind a proxy. The path is the one that was sent, with its
    /// percent-encoding.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <returns>The address, or null when the request has none that a proof can name.</returns>
    internal static Uri? Read(HttpRequest request)
    {
        if (ReadPath(request) is not { } path)
        {
            return null;
        }

        try
        {
            string address = $"{request.Scheme}://{request.Host.ToUriComponent()}{path}";

            return Uri.TryCreate(address, UriKind.Absolute, out Uri? result) ? result : null;
        }
        catch (ArgumentException)
        {
            // HostString throws for an international name in the wrong form.
            return null;
        }
    }

    /// <summary>
    /// Says whether a proof names the path of the request. The server decodes the path that was sent and picks the endpoint
    /// with the result, so both paths are decoded in that way and must then be equal. Dot segments must be in both or in none.
    /// </summary>
    /// <param name="address">The address that <see cref="Read"/> gave.</param>
    /// <param name="named">
    /// The address in the proof, or null when there is none. Its query and its fragment do not count (RFC 9449, section 4.3).
    /// </param>
    /// <returns>Whether the paths are equal. A text without a path that can be read gives false.</returns>
    internal static bool HasPathOf(Uri address, string? named) =>
        named is not null
        && TakePath(address.OriginalString) is { } sentPath
        && TakePath(named.Split('#', 2)[0]) is { } namedPath
        && string.Equals(
            PathString.FromUriComponent(sentPath).Value,
            PathString.FromUriComponent(namedPath).Value,
            StringComparison.Ordinal);

    /// <summary>
    /// Reads the path as the caller sent it. When a proxy took a prefix off, and the app has it in
    /// <see cref="HttpRequest.PathBase"/>, the prefix is put back in front.
    /// </summary>
    private static string? ReadPath(HttpRequest request)
    {
        PathString known = request.PathBase.Add(request.Path);
        string? target = request.HttpContext.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (string.IsNullOrEmpty(target))
        {
            // The server does not say what was sent. ASP.NET Core's test server is one of those.
            return Encode(known);
        }

        string? sent = TakePath(target);

        return sent is null || !request.PathBase.HasValue
            ? sent
            : AddMissingPrefix(sent, known.Value!, request.PathBase.Value.Length); // A path with a base is never null.
    }

    /// <summary>
    /// Takes the path out of the target of a request, or out of an address, as it is written there. For a target, RFC 9112
    /// allows a path, a whole address, <c>*</c>, and a host with a port. The last two have no path.
    /// </summary>
    private static string? TakePath(string target)
    {
        string path = target.Split('?', 2)[0];
        if (path.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            int start = path.IndexOf('/', path.IndexOf("://", StringComparison.Ordinal) + 3);
            path = start < 0 ? "/" : path[start..];
        }

        // Decoding an encoded null character throws, and no path needs one.
        return path.StartsWith('/')
            && !path.AsSpan().ContainsAnyExcept(s_pathCharacters)
            && !path.Contains("%00", StringComparison.Ordinal)
                ? path
                : null;
    }

    /// <summary>
    /// Puts back the prefix that a proxy took off. <c>UsePathBase</c> and <c>Map</c> only move a part of the sent path to the
    /// base, so then nothing is missing. A proxy's prefix is what the known path has in front of the sent one.
    /// </summary>
    /// <param name="sent">The path as it was sent.</param>
    /// <param name="known">The base and the path of the request together, decoded.</param>
    /// <param name="baseLength">The length of the base. A prefix is never longer.</param>
    /// <returns>The whole path, or null when the app changed the path in another way.</returns>
    private static string? AddMissingPrefix(string sent, string known, int baseLength)
    {
        string decoded = PathString.FromUriComponent(sent).Value!; // Never null, because it starts with a slash.
        int prefixLength = known.Length - decoded.Length;
        if (prefixLength > baseLength || !known.EndsWith(decoded, StringComparison.Ordinal))
        {
            return null;
        }

        return prefixLength == 0 ? sent
            : Encode(new PathString(known[..prefixLength])) is { } prefix ? prefix + sent
            : null;
    }

    /// <summary>
    /// Encodes a decoded path. One with a percent sign gives null, because it does not show how that sign was sent.
    /// </summary>
    private static string? Encode(PathString decoded) =>
        decoded.HasValue && !decoded.Value.Contains('%') ? decoded.ToUriComponent() : null;
}
