using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>The settings of an <see cref="OpenBaoSigningKey"/>. It copies them when it is built.</summary>
public sealed class OpenBaoOptions
{
    /// <summary>
    /// The address of the OpenBao server, such as <c>https://openbao.example:8200</c>. Required: null, the default, is
    /// refused. It must be <c>https</c>, or <c>http</c> on the same machine, without a user name, a query or a fragment.
    /// </summary>
    public Uri? Address { get; set; }

    /// <summary>
    /// The name of the key in OpenBao. Required: null, the default, or blank text is refused. So is a name with a slash.
    /// </summary>
    public string? KeyName { get; set; }

    /// <summary>
    /// The path of the transit secrets engine that holds the key. The default is <c>transit</c>. Null or blank text is
    /// refused. So is a slash at the start or the end.
    /// </summary>
    public string MountPath { get; set; } = "transit";

    /// <summary>
    /// Gives the app's current OpenBao token, for example from the file that an OpenBao Agent keeps fresh. Required: null,
    /// the default, is refused. The library asks for the token when it needs one and never keeps it. The function may run
    /// on several threads at once, and it must not return null or blank text, or text with a space or a line break. When it
    /// fails, the library's error names only the type of its error.
    /// </summary>
    public Func<CancellationToken, ValueTask<string>>? GetToken { get; set; }

    /// <summary>
    /// The handler that sends the requests to OpenBao. Null, the default, means the library's own handler. It must not
    /// follow redirects: a handler of .NET itself is refused unless its <c>AllowAutoRedirect</c> is false. It stays the
    /// app's to dispose.
    /// </summary>
    public HttpMessageHandler? BackchannelHttpHandler { get; set; }
}
