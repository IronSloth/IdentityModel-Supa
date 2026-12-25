using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests the settings of <see cref="OpenBaoSigningKey"/>, which are row E-18 of the plan's table.</summary>
public class OpenBaoSettingTests
{
    /// <summary>Changes that make good settings wrong, each with the setting that the error must name.</summary>
    private static readonly Dictionary<string, (Action<OpenBaoOptions> Change, string Setting)> s_wrongSettings = new()
    {
        ["no address"] = (options => options.Address = null, nameof(OpenBaoOptions.Address)),
        ["an address that is not complete"] =
            (options => options.Address = new Uri("/openbao", UriKind.Relative), nameof(OpenBaoOptions.Address)),
        ["http on another machine"] =
            (options => options.Address = new Uri("http://openbao.test:8200"), nameof(OpenBaoOptions.Address)),
        ["http on another IP address"] =
            (options => options.Address = new Uri("http://192.0.2.1:8200"), nameof(OpenBaoOptions.Address)),
        ["http on a machine whose name starts with localhost"] =
            (options => options.Address = new Uri("http://localhost.openbao.test:8200"), nameof(OpenBaoOptions.Address)),
        ["another scheme on the same machine"] =
            (options => options.Address = new Uri("ftp://localhost:8200"), nameof(OpenBaoOptions.Address)),
        ["the address of a file"] =
            (options => options.Address = new Uri("file:///openbao"), nameof(OpenBaoOptions.Address)),
        ["no key name"] = (options => options.KeyName = null, nameof(OpenBaoOptions.KeyName)),
        ["an empty key name"] = (options => options.KeyName = string.Empty, nameof(OpenBaoOptions.KeyName)),
        ["a key name of spaces"] = (options => options.KeyName = "  ", nameof(OpenBaoOptions.KeyName)),

        // An app without nullable checks can set null here.
        ["no mount path"] = (options => options.MountPath = null!, nameof(OpenBaoOptions.MountPath)),
        ["an empty mount path"] = (options => options.MountPath = string.Empty, nameof(OpenBaoOptions.MountPath)),
        ["a mount path of spaces"] = (options => options.MountPath = "  ", nameof(OpenBaoOptions.MountPath)),
        ["no function for the credential"] = (options => options.GetToken = null, nameof(OpenBaoOptions.GetToken)),
    };

    /// <summary>One row for each wrong setting.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongSettings => TestRows.Named(s_wrongSettings.Keys);

    /// <summary>A setting that is missing or not allowed is an error that names it, before anything is sent.</summary>
    [Theory(DisplayName = "E-18 OpenBao settings: refuses")]
    [MemberData(nameof(WrongSettings))]
    public void Should_NameTheSetting_When_ItIsMissingOrNotAllowed(string name)
    {
        (Action<OpenBaoOptions> change, string setting) = s_wrongSettings[name];
        using var openBao = new StandInOpenBao();
        OpenBaoOptions options = openBao.NewOptions();
        new OpenBaoSigningKey(options).Dispose();

        change(options);
        Action act = () => new OpenBaoSigningKey(options).Dispose();

        act.Should().Throw<ArgumentException>().Which.Message.Should().Contain(setting);
        openBao.Addresses.Should().BeEmpty();
    }

    /// <summary>The address may be https anywhere, or http on the same machine under each of its names.</summary>
    [Fact(DisplayName = "E-18 OpenBao settings: takes https anywhere and http on the same machine only")]
    public void Should_DecideByTheMachine_When_TheAddressIsHttp()
    {
        using var openBao = new StandInOpenBao();
        string[] allowed =
            ["https://openbao.test:8200", "http://localhost:8200", "http://127.0.0.1:8200", "http://[::1]:8200"];

        allowed.Should().AllSatisfy(address => Build(address).Should().NotThrow("{0} is allowed", address));
        Build("http://openbao.test:8200").Should().Throw<ArgumentException>()
            .Which.Message.Should().Contain(nameof(OpenBaoOptions.Address));

        Action Build(string address) => () =>
        {
            OpenBaoOptions options = openBao.NewOptions();
            options.Address = new Uri(address);
            new OpenBaoSigningKey(options).Dispose();
        };
    }

    /// <summary>The key copies its settings when it is built.</summary>
    [Fact(DisplayName = "OpenBao settings: a later change has no effect")]
    public async Task Should_KeepItsSettings_When_TheOptionsChangeLater()
    {
        using var openBao = new StandInOpenBao();
        OpenBaoOptions options = openBao.NewOptions();
        using var key = new OpenBaoSigningKey(options);

        options.Address = new Uri("https://other.test");
        options.KeyName = "other";
        options.MountPath = "other";
        options.GetToken = _ => throw new InvalidOperationException("This function was set too late.");
        await key.ExportPublicJwkAsync(TestContext.Current.CancellationToken);

        openBao.Addresses.Select(address => address.AbsoluteUri).Should()
            .Equal($"https://openbao.test:8200/v1/transit/keys/{StandInOpenBao.KeyName}");
    }
}
