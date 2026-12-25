using System.Collections.Generic;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Makes theory rows whose display name shows the name of the case.</summary>
internal static class TestRows
{
    /// <summary>Makes one row for each case.</summary>
    internal static IEnumerable<TheoryDataRow<string>> Named(IEnumerable<string> names)
    {
        foreach (string name in names)
        {
            yield return new TheoryDataRow<string>(name) { Label = name };
        }
    }
}
