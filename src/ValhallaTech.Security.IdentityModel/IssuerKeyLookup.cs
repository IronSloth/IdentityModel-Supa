namespace ValhallaTech.Security.IdentityModel;

/// <summary>What an <see cref="IssuerKeySource"/> knows at one time.</summary>
/// <param name="Key">The key that the token names, or null when no key with that ID counts now.</param>
/// <param name="HasLastReadFailed">Whether the last finished read failed.</param>
/// <param name="ReadNumber">The number of the last finished read. It is 0 before the first one ends.</param>
internal readonly record struct IssuerKeyLookup(IssuerKeySettings? Key, bool HasLastReadFailed, long ReadNumber);
