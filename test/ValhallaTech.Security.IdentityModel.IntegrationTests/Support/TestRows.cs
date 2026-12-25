using System;
using System.Collections.Generic;
using System.Linq;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>Turns the rows of an acceptance criterion into test cases, each with its own display name.</summary>
internal static class TestRows
{
    /// <summary>Makes one case per row. The display name is <c>{ids}: {row}</c>.</summary>
    public static IEnumerable<TheoryDataRow<string>> Once(string ids, IEnumerable<string> rows) =>
        rows.Select(row => new TheoryDataRow<string>(row) { TestDisplayName = $"{ids}: {row}", Label = string.Empty });

    /// <summary>
    /// Makes two cases per row, one for each route. The display name is <c>{ids}: {row} ({route})</c>.
    /// </summary>
    public static IEnumerable<TheoryDataRow<string, Route>> ForBothRoutes(string ids, IEnumerable<string> rows) =>
        from row in rows
        from route in Enum.GetValues<Route>()
        select new TheoryDataRow<string, Route>(row, route)
        {
            TestDisplayName = $"{ids}: {row} ({(route is Route.Api ? "API" : "direct use")})",
            Label = string.Empty,
        };
}
