using System;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>
/// Says how an API remembers the DPoP proofs that were used, because each proof counts once. Set exactly one of
/// <see cref="SharedProofRecord"/> and <see cref="RunsAsOneCopy"/>. With neither or both, the app does not start.
/// </summary>
public sealed class DPoPOptions
{
    /// <summary>
    /// Gives the record that all copies of the API share. It is called once, when the app starts, with the app's services,
    /// and it must not return null. Null, the default, means that there is no shared record.
    /// </summary>
    public Func<IServiceProvider, IDPoPProofRecord>? SharedProofRecord { get; set; }

    /// <summary>
    /// States that only one copy of the API runs at any time, also while a new version replaces the old one. The proofs are
    /// then remembered in the app's memory. False by default.
    /// </summary>
    public bool RunsAsOneCopy { get; set; }
}
