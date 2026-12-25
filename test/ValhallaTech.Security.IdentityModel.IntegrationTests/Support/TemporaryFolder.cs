using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>Deletes the temporary folders of the tests.</summary>
internal static class TemporaryFolder
{
    private const int Attempts = 50;
    private static readonly TimeSpan s_pause = TimeSpan.FromMilliseconds(100);

    /// <summary>
    /// Deletes a folder and everything in it. Windows can keep a file of a stopped process locked for a moment, so this
    /// tries again for some seconds, and then lets the error reach the caller.
    /// </summary>
    public static async Task DeleteAsync(DirectoryInfo folder)
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                folder.Delete(recursive: true);
                return;
            }
            catch (DirectoryNotFoundException)
            {
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException && attempt < Attempts)
            {
                await Task.Delay(s_pause, CancellationToken.None);
            }
        }
    }
}
