using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>Reads the key set that one issuer publishes. The issuer's metadata document says where it is.</summary>
/// <param name="client">The client for both requests. It limits the size of each answer.</param>
/// <param name="issuer">The issuer, exactly as its metadata document must name it.</param>
/// <param name="metadataAddress">The <c>https</c> address of the metadata document.</param>
/// <param name="algorithms">The algorithms that the issuer may use.</param>
/// <param name="clock">The app's clock, which measures <see cref="s_timeLimit"/>.</param>
internal sealed class PublishedKeySet(
    HttpClient client,
    string issuer,
    Uri metadataAddress,
    IReadOnlySet<string> algorithms,
    TimeProvider clock)
{
    /// <summary>The largest answer that is read, in bytes.</summary>
    internal const int MaxAnswerLength = 1024 * 1024;

    /// <summary>How long one read may take, with both of its requests.</summary>
    internal static readonly TimeSpan s_timeLimit = TimeSpan.FromSeconds(10);

    /// <summary>Whether a text is a full <c>https</c> address, from which keys may be read.</summary>
    internal static bool IsHttpsAddress(string? text, out Uri address) =>
        Uri.TryCreate(text, UriKind.Absolute, out address!) && address.Scheme == Uri.UriSchemeHttps;

    /// <summary>Reads the metadata document and then the key set.</summary>
    /// <returns>The keys that count, by key ID, or null when the read failed.</returns>
    /// <exception cref="OperationCanceledException">The read took longer than <see cref="s_timeLimit"/>.</exception>
    internal async Task<IReadOnlyDictionary<string, IssuerKey>?> ReadAsync()
    {
        using var timeout = new CancellationTokenSource(s_timeLimit, clock);

        // A handler of the app may go on after the cancellation. The read ends all the same.
        return await ReadDocumentsAsync(timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
    }

    /// <summary>Reads both documents. It never throws, because nobody waits for it any more when the time is up.</summary>
    private async Task<IReadOnlyDictionary<string, IssuerKey>?> ReadDocumentsAsync(CancellationToken ct)
    {
        try
        {
            string metadata = await GetAsync(metadataAddress, ct).ConfigureAwait(false);
            if (!StrictJson.TryReadObject(Encoding.UTF8.GetBytes(metadata), out JsonElement json)
                || json.GetProperty("issuer").GetString() != issuer
                || !IsHttpsAddress(json.GetProperty("jwks_uri").GetString(), out Uri keySetAddress))
            {
                return null;
            }

            string keySet = await GetAsync(keySetAddress, ct).ConfigureAwait(false);
            return JwkReader.TryReadPublished(keySet, algorithms, out IReadOnlyDictionary<string, IssuerKey> keys)
                ? keys
                : null;
        }
        catch (Exception)
        {
            // Whatever goes wrong here, also in a handler of the app, is a failed read and never an error of a check.
            return null;
        }
    }

    private async Task<string> GetAsync(Uri address, CancellationToken ct)
    {
        using HttpResponseMessage answer = await client.GetAsync(address, ct).ConfigureAwait(false);

        // A handler of the app may follow redirects by itself. The request in the answer then has another address.
        return answer.StatusCode is HttpStatusCode.OK && answer.RequestMessage?.RequestUri == address
            ? await answer.Content.ReadAsStringAsync(ct).ConfigureAwait(false)
            : throw new HttpRequestException("The answer is not the document that was asked for.");
    }
}
