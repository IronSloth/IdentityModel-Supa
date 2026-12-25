using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using AwesomeAssertions;
using AwesomeAssertions.Execution;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests;

/// <summary>Checks the HTML that the <c>newpassword</c> tag renders in a real Razor page.</summary>
public class NewPasswordRenderTests
{
    private const string PagePath = "/NewPassword";
    private const string PostedText = "Posted-Text-1";

    /// <summary>A plain string property renders as a password input without a value when the form is shown again.</summary>
    [Fact]
    public async Task Should_RenderPasswordInputWithoutValue_When_PlainStringPropertyIsPosted()
    {
        string html = await PostAsync("Password", TestContext.Current.CancellationToken);

        AssertPasswordInputWithoutValue(html, "Password");
    }

    /// <summary>A property marked as a password renders as a password input without a value when the form is shown again.</summary>
    [Fact]
    public async Task Should_RenderPasswordInputWithoutValue_When_PasswordDataTypePropertyIsPosted()
    {
        string html = await PostAsync("TypedPassword", TestContext.Current.CancellationToken);

        AssertPasswordInputWithoutValue(html, "TypedPassword");
    }

    /// <summary>A tag with the attribute <c>type="text"</c> still renders a password input without a value.</summary>
    [Fact]
    public async Task Should_RenderPasswordInputWithoutValue_When_TheTagAsksForText()
    {
        string html = await PostAsync("TextPassword", TestContext.Current.CancellationToken);

        AssertPasswordInputWithoutValue(html, "TextPassword");
    }

    /// <summary>The input keeps its name, its id and the attributes that come from the property's validation rules.</summary>
    [Fact]
    public async Task Should_RenderNameIdAndValidationAttributes_When_PropertyHasValidationRules()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using WebApplication app = await RazorPageHost.StartAsync(cancellationToken);
        using HttpClient client = app.GetTestClient();

        string html = await client.GetStringAsync(PagePath, cancellationToken);

        Dictionary<string, string> attributes = ReadAttributes(html, "Password");
        attributes.Should().Contain(new Dictionary<string, string>
        {
            ["id"] = "Password",
            ["name"] = "Password",
            ["maxlength"] = "64",
            ["data-val"] = "true",
            ["data-val-length-max"] = "64",
            ["data-val-length-min"] = "8",
        });
        attributes.Should().ContainKeys("data-val-required", "data-val-length");
    }

    private static async Task<string> PostAsync(string field, CancellationToken cancellationToken)
    {
        await using WebApplication app = await RazorPageHost.StartAsync(cancellationToken);
        using HttpClient client = app.GetTestClient();
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { [field] = PostedText });

        using HttpResponseMessage response = await client.PostAsync(PagePath, form, cancellationToken);
        response.EnsureSuccessStatusCode();

        return await response.Content.ReadAsStringAsync(cancellationToken);
    }

    private static void AssertPasswordInputWithoutValue(string html, string field)
    {
        string postedLength = PostedText.Length.ToString(CultureInfo.InvariantCulture);
        FindById(html, $"{field}-length").Value.Should().Be(postedLength, "the page must have received the posted text");

        Dictionary<string, string> attributes = ReadAttributes(html, field);
        using var scope = new AssertionScope();
        attributes.Should().Contain("type", "password");
        attributes.Should().NotContainKey("value");
        html.Should().NotContain(PostedText);
    }

    private static Dictionary<string, string> ReadAttributes(string html, string id)
    {
        XElement input = FindById(html, id);
        input.Name.LocalName.Should().Be("input");

        return input.Attributes().ToDictionary(attribute => attribute.Name.LocalName, attribute => attribute.Value);
    }

    private static XElement FindById(string html, string id)
        => XDocument.Parse(html).Descendants().Single(element => element.Attribute("id")?.Value == id);
}
