using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace ReadmeExamples;

/// <summary>Reads the marked regions of the example tests, and compares the C# blocks of a readme with them.</summary>
/// <remarks>
/// <para>
/// A region starts at <c>#region example: id</c> and ends at the next <c>#endregion</c>. An example can have several parts
/// in one file, with code of the test between them. Its text is all its parts in order, with nothing added between them.
/// </para>
/// <para>
/// In a readme, the line <c>&lt;!-- example: id --&gt;</c> comes before each C# block, with at most empty lines between them.
/// A C# block is a fenced block or a <c>&lt;pre lang="..."&gt;</c> element whose language is <c>csharp</c>, <c>cs</c>,
/// <c>c#</c>, <c>csx</c> or <c>cake</c>. A fence may follow the mark of a list item on its line.
/// </para>
/// <para>
/// Line endings do not count. Nor does the indentation that all lines of a part, or of a block, share. Every other
/// character counts.
/// </para>
/// </remarks>
internal static partial class ReadmeCheck
{
    private const string RegionStart = "#region example: ";
    private const string RegionEnd = "#endregion";
    private const string PreEnd = "</pre>";

    private static readonly string[] s_csharpNames = ["csharp", "cs", "c#", "csx", "cake"];

    /// <summary>Reads the examples in one source file.</summary>
    /// <param name="source">The text of the file.</param>
    /// <returns>The text of each example, by its ID.</returns>
    public static Dictionary<string, string> ReadRegions(string source)
    {
        var parts = new Dictionary<string, List<string>>();
        List<string>? part = null;
        string id = string.Empty;
        foreach (string line in SplitLines(source))
        {
            string text = line.Trim();
            if (text.StartsWith(RegionStart, StringComparison.Ordinal))
            {
                id = text[RegionStart.Length..];
                part = [];
            }
            else if (part is not null && text == RegionEnd)
            {
                parts.TryAdd(id, []);
                parts[id].AddRange(RemoveSharedIndentation(part));
                part = null;
            }
            else
            {
                part?.Add(line);
            }
        }

        return parts.ToDictionary(entry => entry.Key, entry => ToText(entry.Value));
    }

    /// <summary>Finds everything that is wrong with the examples in a readme.</summary>
    /// <param name="readme">The readme's path, for the messages.</param>
    /// <param name="content">The readme's text.</param>
    /// <param name="regions">The text of each example, by its ID.</param>
    /// <param name="needed">The IDs that this readme must have. It may also have others.</param>
    /// <returns>One message for each problem.</returns>
    public static List<string> FindProblems(
        string readme,
        string content,
        IReadOnlyDictionary<string, string> regions,
        IEnumerable<string> needed)
    {
        var problems = new List<string>();
        var found = new HashSet<string>();
        foreach (Block block in ReadBlocks(content))
        {
            string place = $"{readme}, line {block.Line}";
            if (block is { Id: null, IsCSharp: false })
            {
                problems.Add($"{place}: a pre tag must be on one line.");
            }
            else if (block.Id is null)
            {
                problems.Add($"{place}: a C# block has no example ID.");
            }
            else if (!block.IsCSharp)
            {
                problems.Add($"{place}: no C# block follows the example ID '{block.Id}'.");
            }
            else if (!regions.TryGetValue(block.Id, out string? region))
            {
                problems.Add($"{place}: there is no example '{block.Id}'.");
            }
            else if (!found.Add(block.Id))
            {
                problems.Add($"{place}: the example '{block.Id}' is there twice.");
            }
            else if (block.Text != region)
            {
                problems.Add($"{place}: the example '{block.Id}' differs from its tested code. {Compare(block.Text, region)}");
            }
        }

        problems.AddRange(needed.Where(id => !found.Contains(id)).Select(id => $"{readme}: the example '{id}' is missing."));

        return problems;
    }

    /// <summary>Finds each C# block, and each example ID that no C# block follows.</summary>
    private static List<Block> ReadBlocks(string content)
    {
        string[] lines = SplitLines(content);
        var blocks = new List<Block>();
        (string Id, int Line)? waiting = null;
        for (int i = 0; i < lines.Length; i++)
        {
            if (lines[i].Trim().Length == 0)
            {
                continue;
            }

            Match fence = Fence.Match(lines[i]);
            Match opening = fence.Success ? fence : PreStart.Match(lines[i]);
            bool isCSharp = opening.Success
                && s_csharpNames.Contains(opening.Groups["language"].Value, StringComparer.OrdinalIgnoreCase);
            if (waiting is { } id && !isCSharp)
            {
                blocks.Add(new Block(id.Line, id.Id, IsCSharp: false, string.Empty));
            }

            if (!opening.Success)
            {
                Match marker = Marker.Match(lines[i]);
                waiting = marker.Success ? (marker.Groups["id"].Value, i + 1) : null;
                if (SplitPreStart.IsMatch(lines[i]))
                {
                    blocks.Add(new Block(i + 1, Id: null, IsCSharp: false, string.Empty));
                }

                continue;
            }

            int start = i + 1;
            string[] code;
            if (fence.Success)
            {
                code = [.. lines.Skip(start).TakeWhile(line => !IsEndOf(fence.Groups["fence"].Value, line))];
                i = start + code.Length;
            }
            else
            {
                code = ReadPre(lines[i][(opening.Index + opening.Length)..], lines[start..]);
                i += code.Length - 1;
            }

            if (isCSharp)
            {
                blocks.Add(new Block(start, waiting?.Id, IsCSharp: true, ToText(RemoveSharedIndentation(code))));
            }

            waiting = null;
        }

        if (waiting is { } last)
        {
            blocks.Add(new Block(last.Line, last.Id, IsCSharp: false, string.Empty));
        }

        return blocks;
    }

    /// <summary>Whether a line ends a block: only the characters of its fence, and at least as many.</summary>
    private static bool IsEndOf(string fence, string line)
    {
        string text = line.Trim(' ', '\t', '>');

        return text.Length >= fence.Length && text.All(character => character == fence[0]);
    }

    /// <summary>Reads a <c>pre</c> element up to its end tag, as it is written.</summary>
    /// <param name="first">The rest of the line after the start tag.</param>
    /// <param name="others">The lines after that one.</param>
    private static string[] ReadPre(string first, string[] others)
    {
        var code = new List<string>();
        foreach (string line in others.Prepend(first))
        {
            int end = line.IndexOf(PreEnd, StringComparison.OrdinalIgnoreCase);
            code.Add(end < 0 ? line : line[..end]);
            if (end >= 0)
            {
                break;
            }
        }

        return [.. code];
    }

    private static string[] SplitLines(string text) => text.ReplaceLineEndings("\n").Split('\n');

    private static IEnumerable<string> RemoveSharedIndentation(IReadOnlyCollection<string> lines)
    {
        int shared = lines.Where(line => line.Trim().Length > 0)
            .Select(line => line.Length - line.TrimStart().Length)
            .DefaultIfEmpty()
            .Min();

        return lines.Select(line => line.Trim().Length > 0 ? line[shared..] : string.Empty);
    }

    /// <summary>Joins lines, without the empty ones at the start and at the end.</summary>
    private static string ToText(IEnumerable<string> lines) => string.Join('\n', lines).Trim('\n');

    /// <summary>Shows the first line that differs.</summary>
    private static string Compare(string block, string region)
    {
        string[] actual = block.Split('\n');
        string[] expected = region.Split('\n');
        int same = actual.Zip(expected).TakeWhile(pair => pair.First == pair.Second).Count();

        return $"Line {same + 1} of the block is '{LineAt(actual, same)}' and must be '{LineAt(expected, same)}'.";
    }

    private static string LineAt(string[] lines, int index) => index < lines.Length ? lines[index] : "(no line)";

    [GeneratedRegex(@"^\s*<!-- example: (?<id>.+) -->\s*$")]
    private static partial Regex Marker { get; }

    /// <summary>A line with a backtick after a fence of backticks is text with inline code, not the start of a block.</summary>
    [GeneratedRegex(@"^(?:[\s>]|(?:[-*+]|[0-9]+[.)])\s)*(?<fence>`{3,}(?=[^`]*$)|~{3,})\s*(?<language>[A-Za-z#]*)")]
    private static partial Regex Fence { get; }

    /// <summary>A backtick before the tag means that the line shows the tag itself.</summary>
    [GeneratedRegex(
        @"(?<!`)<pre\b[^>]*\slang\s*=\s*[""']?(?<language>[A-Za-z#]+)[^>]*>",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PreStart { get; }

    /// <summary>A <c>pre</c> tag that does not end on its line. Its language can be on the next one.</summary>
    [GeneratedRegex("(?<!`)<pre\\b[^>]*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SplitPreStart { get; }

    /// <summary>A C# block, an example ID without one, or a <c>pre</c> tag that is split over lines.</summary>
    /// <param name="Line">The line number of the fence or the tag, or of the ID when no C# block follows.</param>
    /// <param name="Id">The example ID before the block, or null when there is none.</param>
    /// <param name="IsCSharp">Whether there is a C# block. Without one and without an ID, it is a split tag.</param>
    /// <param name="Text">The code.</param>
    private sealed record Block(int Line, string? Id, bool IsCSharp, string Text);
}
