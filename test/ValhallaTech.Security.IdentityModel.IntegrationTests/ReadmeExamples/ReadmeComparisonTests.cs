using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ReadmeExamples;

/// <summary>
/// AC-60: every C# block in the readmes and the guides is a copy of tested code. The test reads <c>README.md</c>, the
/// readme of each package, <c>src/&lt;package&gt;/README.md</c>, and two guides in <c>docs/</c>. <see cref="ReadmeCheck"/>
/// says how it finds a block and its tested code. Its rules for a readme are also the rules for a guide.
/// </summary>
[Trait("AC", "AC-60")]
public class ReadmeComparisonTests
{
    private const string RootReadme = "README.md";
    private const string CoreReadme = "src/ValhallaTech.Security.IdentityModel/README.md";
    private const string AspNetCoreReadme = "src/ValhallaTech.Security.IdentityModel.AspNetCore/README.md";
    private const string GettingStartedGuide = "docs/getting-started.md";
    private const string RefusedTokensGuide = "docs/refused-tokens.md";
    private const string ExampleFolder = "test/ValhallaTech.Security.IdentityModel.IntegrationTests/ReadmeExamples";
    private const string GoodBlock = "<!-- example: two -->\n```csharp\nStop();\n```";

    /// <summary>
    /// The examples that each readme and guide must have. In a readme, an example belongs to the package that it shows. Each
    /// file may also have other examples. <c>README.md</c> and <c>docs/refused-tokens.md</c> need none.
    /// </summary>
    private static readonly Dictionary<string, string[]> s_needed = new()
    {
        [RootReadme] = [],
        [CoreReadme] =
        [
            "direct-use",
            "choice-es512",
            "choice-mldsa",
            "choice-outside-provider",
            "choice-token-type",
            "choice-private-export",
            "encrypted-tokens",
            "openbao-signing",
        ],
        [AspNetCoreReadme] = ["api-setup", "dpop-shared-record", "dpop-one-copy", "dpop-caller", "password-rules"],
        [GettingStartedGuide] = ["getting-started-issuer", "getting-started-api"],
        [RefusedTokensGuide] = [],
    };

    private static readonly Dictionary<string, string> s_sampleRegions = new()
    {
        ["one"] = "if (isReady)\n{\n    Run();\n}",
        ["two"] = "Stop();",
    };

    /// <summary>One case per kind of problem.</summary>
    public static IEnumerable<TheoryDataRow<string, string[]>> WrongReadmes =>
    [
        Row(
            "a block with other text",
            "<!-- example: one -->\n```csharp\nif (isReady)\n{\n    Run(1);\n}\n```",
            "R.md, line 6: the example 'one' differs from its tested code. "
            + "Line 3 of the block is '    Run(1);' and must be '    Run();'."),
        Row(
            "a block with an unknown ID",
            "<!-- example: three -->\n```csharp\nStop();\n```",
            "R.md, line 6: there is no example 'three'."),
        Row("a C# block without an ID", "```C#\nStop();\n```", NoId(5)),
        Row("a C# block on the line of a list item", "- ```csharp\n  Stop();\n  ```", NoId(5)),
        Row("a C# block in a pre element", "<pre lang=\"csharp\">\nStop();\n</pre>", NoId(5)),
        Row(
            "a pre tag that is split over two lines",
            "<pre\n  lang=\"csharp\">\nStop();\n</pre>",
            "R.md, line 5: a pre tag must be on one line."),
        Row("a block of csx", "```csx\nStop();\n```", NoId(5)),
        Row("a block of cake", "```cake\nStop();\n```", NoId(5)),
        Row("a C# block after a line with inline triple backticks", "```Stop()``` stops.\n```csharp\nStop();\n```", NoId(6)),
        Row(
            "an ID that text separates from its block",
            "<!-- example: one -->\nText\n```cs\nStop();\n```",
            "R.md, line 5: no C# block follows the example ID 'one'.",
            NoId(7)),
        Row("an ID that is there twice", GoodBlock, "R.md, line 6: the example 'two' is there twice."),
    ];

    /// <summary>The folder of the repository, which the project file writes into this assembly.</summary>
    private static string Repository { get; } = typeof(ReadmeComparisonTests).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Single(attribute => attribute.Key == "RepositoryDirectory")
        .Value!; // The project file always sets it.

    /// <summary>
    /// It fails for a missing block, a block with other text, a block with an unknown ID, a C# block without an ID, and an ID
    /// that is in one file twice.
    /// </summary>
    [Fact(DisplayName = "AC-60 readmes: every C# block is a copy of tested code")]
    public async Task Should_HoldTheTestedCode_When_AReadmeShowsAnExample()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        Dictionary<string, string> regions = await ReadRegionsAsync(cancellationToken);
        var problems = new List<string>();
        foreach ((string readme, string[] needed) in s_needed)
        {
            string path = Path.Combine(Repository, readme);
            string content = File.Exists(path) ? await File.ReadAllTextAsync(path, cancellationToken) : string.Empty;
            problems.AddRange(ReadmeCheck.FindProblems(readme, content, regions, needed));
        }

        string.Join('\n', problems).Should().BeEmpty();
    }

    /// <summary>The marked regions are exactly the examples that the readmes and the guides need.</summary>
    [Fact(DisplayName = "AC-60 readmes: there is tested code for each example and no other")]
    public async Task Should_HaveOneRegionPerExample_When_TheSourceIsRead()
    {
        Dictionary<string, string> regions = await ReadRegionsAsync(TestContext.Current.CancellationToken);

        regions.Keys.Should().BeEquivalentTo(s_needed.Values.SelectMany(ids => ids));
        regions.Values.Should().NotContain(string.Empty);
    }

    /// <summary>The comparison finds each kind of problem, and nothing else.</summary>
    /// <param name="content">What the readme has after a good block of the example <c>two</c>.</param>
    /// <param name="expected">The messages.</param>
    [Theory]
    [MemberData(nameof(WrongReadmes))]
    public void Should_NameTheProblem_When_AReadmeIsWrong(string content, string[] expected)
    {
        List<string> problems = ReadmeCheck.FindProblems("R.md", $"{GoodBlock}\n{content}", s_sampleRegions, ["two"]);

        problems.Should().Equal(expected);
    }

    /// <summary>A readme without a block that it needs has a problem.</summary>
    [Fact(DisplayName = "AC-60 readmes: the comparison finds a missing block")]
    public void Should_NameTheExample_When_ItsBlockIsMissing()
    {
        List<string> problems = ReadmeCheck.FindProblems("R.md", GoodBlock, s_sampleRegions, ["one", "two"]);

        problems.Should().Equal("R.md: the example 'one' is missing.");
    }

    /// <summary>Line endings, shared indentation, empty lines around the code and other blocks do not matter.</summary>
    [Fact(DisplayName = "AC-60 readmes: the comparison ignores line endings and shared indentation")]
    public void Should_FindNoProblem_When_OnlyLineEndingsAndSharedIndentationDiffer()
    {
        const string Content = """
            ```json
            { "a": "```csharp" }
            ```

            <!-- example: one -->

              ```csharp
              if (isReady)
              {
                  Run();
              }
              ```
            """;

        List<string> problems = ReadmeCheck.FindProblems(
            "R.md",
            Content.ReplaceLineEndings("\r\n"),
            s_sampleRegions,
            ["one"]);

        problems.Should().BeEmpty();
    }

    /// <summary>The parts of a region become one text, without the code of the test between them.</summary>
    [Fact(DisplayName = "AC-60 readmes: the parts of a region become one text")]
    public void Should_JoinTheParts_When_ARegionHasSeveral()
    {
        string[] source =
        [
            "    #region example: one",
            "    Run(() =>",
            "    {",
            "        Work();",
            "        #endregion",
            "        Check();",
            "        #region example: one",
            "    });",
            "    #endregion",
        ];

        Dictionary<string, string> regions = ReadmeCheck.ReadRegions(string.Join("\r\n", source));

        regions.Should().Equal(new Dictionary<string, string> { ["one"] = "Run(() =>\n{\n    Work();\n});" });
    }

    private static string NoId(int line) => $"R.md, line {line}: a C# block has no example ID.";

    private static TheoryDataRow<string, string[]> Row(string kind, string content, params string[] expected) =>
        new(content, expected) { TestDisplayName = $"AC-60 readmes: the comparison finds {kind}", Label = string.Empty };

    private static async Task<Dictionary<string, string>> ReadRegionsAsync(CancellationToken cancellationToken)
    {
        var regions = new Dictionary<string, string>();
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Repository, ExampleFolder), "*.cs"))
        {
            foreach ((string id, string text) in ReadmeCheck.ReadRegions(await File.ReadAllTextAsync(file, cancellationToken)))
            {
                regions.Add(id, text); // Fails when two files have the same example.
            }
        }

        return regions;
    }
}
