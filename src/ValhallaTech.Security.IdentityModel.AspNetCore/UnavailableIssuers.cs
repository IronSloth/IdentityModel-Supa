using System;
using System.Collections.Generic;
using System.Threading;
using Microsoft.IdentityModel.JsonWebTokens;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>
/// Remembers the issuers whose keys could not be read, so that the app's log gets one warning for each outage and not one
/// for each request. Threads can share it.
/// </summary>
internal sealed class UnavailableIssuers
{
    private readonly Lock _lock = new();

    /// <summary>The last change of each issuer that has had an outage.</summary>
    private readonly Dictionary<string, Change> _changes = new(StringComparer.Ordinal);
    private volatile int _outages;

    /// <summary>Notes the result of one check.</summary>
    /// <param name="token">The token that was checked.</param>
    /// <param name="result">Its result.</param>
    /// <returns>Whether the token's issuer was available until now, and no longer is.</returns>
    internal bool HasNewOutage(string token, TokenCheckResult result)
    {
        // A refused result without a read number says nothing about the issuer, because the token was refused before its keys
        // were needed.
        if (!result.IssuerUnavailable && ((!result.IsValid && result.IssuerReadNumber == 0) || _outages == 0))
        {
            return false;
        }

        string issuer = ReadIssuer(token, result);
        lock (_lock)
        {
            Change last = _changes.GetValueOrDefault(issuer);

            // A check that took long can bring news that is older than the last change.
            if (result.IssuerUnavailable == last.IsOutage || result.IssuerReadNumber < last.ReadNumber)
            {
                return false;
            }

            _changes[issuer] = new Change(result.IssuerUnavailable, result.IssuerReadNumber);
            _outages += result.IssuerUnavailable ? 1 : -1;
            return result.IssuerUnavailable;
        }
    }

    /// <summary>
    /// Gives the issuer that the validator found, because an encrypted token does not show its issuer. The validator always
    /// names it when the issuer's keys were needed. Only tests make a result without one, and always for a signed token.
    /// </summary>
    private static string ReadIssuer(string token, TokenCheckResult result) => result.Issuer ?? new JsonWebToken(token).Issuer;

    /// <summary>Whether an issuer became unavailable or came back, and the read that showed it.</summary>
    private readonly record struct Change(bool IsOutage, long ReadNumber);
}
