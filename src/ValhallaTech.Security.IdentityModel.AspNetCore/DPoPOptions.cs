using System;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HostFiltering;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>
/// Says how an API remembers the DPoP proofs that were used, because each proof counts once. Set exactly one of
/// <see cref="SharedProofRecord"/> and <see cref="RunsAsOneCopy"/>. With neither or both, the app does not start.
/// </summary>
/// <remarks>
/// <para>
/// A proof names the address of its request, and the API compares it with the host of the request. ASP.NET Core allows every
/// host by default, so an app with DPoP must set <c>AllowedHosts</c>, in its configuration or in
/// <see cref="HostFilteringOptions.AllowedHosts"/>, to the API's own names. A proxy should pass the <c>Host</c>
/// header of the caller on.
/// </para>
/// <para>
/// Behind a proxy that sends the caller's host in <c>X-Forwarded-Host</c> instead, the app must call
/// <c>UseForwardedHeaders()</c> before <c>UseAuthentication()</c>, and add <c>ForwardedHeaders.XForwardedHost</c> to
/// <see cref="ForwardedHeadersOptions.ForwardedHeaders"/>. It must also set
/// <see cref="ForwardedHeadersOptions.AllowedHosts"/> to the API's own names, and the addresses of its proxies in
/// <see cref="ForwardedHeadersOptions.KnownProxies"/> or <see cref="ForwardedHeadersOptions.KnownIPNetworks"/>.
/// ASP.NET Core checks <see cref="HostFilteringOptions.AllowedHosts"/> before it reads that header, so that list then also
/// needs the name that the proxy itself sends in <c>Host</c>.
/// </para>
/// <para>
/// The API sends no nonce, so use tokens that are valid for a short time only.
/// </para>
/// </remarks>
public sealed class DPoPOptions
{
    /// <summary>
    /// Gives the record that all copies of the API share. It is called once, when the app starts, with the app's services,
    /// and it must not return null. Null, the default, means that there is no shared record. The clocks of the copies must be
    /// within 60 seconds of each other. With a shared record and with <see cref="RunsAsOneCopy"/>, the API needs a clock that
    /// is kept right, for example with NTP, because the time decides how long a proof counts and how long it is remembered.
    /// </summary>
    public Func<IServiceProvider, IDPoPProofRecord>? SharedProofRecord { get; set; }

    /// <summary>
    /// States that only one copy of the API runs at any time, even while a new version replaces the old one. The proofs are
    /// then remembered in the app's memory, and a restart forgets them. False by default.
    /// </summary>
    /// <remarks>
    /// When the date of the API's clock goes back, the API can answer 503 to requests with a correct proof, because it cannot
    /// tell whether a proof is new. That ends when the date is late enough again. It can take long after the correction of a
    /// date that was far ahead, and a restart of the API then ends it at once.
    /// </remarks>
    public bool RunsAsOneCopy { get; set; }
}
