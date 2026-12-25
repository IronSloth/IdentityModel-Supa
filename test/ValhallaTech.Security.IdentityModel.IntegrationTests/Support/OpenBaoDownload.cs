using System;
using System.Formats.Tar;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// Gets OpenBao's own program from its GitHub release. <c>test/openbao/openbao.json</c> names the version and the SHA-256
/// of each archive, and nothing else is ever unpacked. An archive that is right stays in <c>test/openbao/.cache</c>, and
/// its hash is checked again before each use.
/// </summary>
/// <param name="handler">The handler that sends the request. It stays the caller's to dispose.</param>
/// <param name="cacheFolder">The folder that keeps the archive.</param>
internal sealed class OpenBaoDownload(HttpMessageHandler handler, string cacheFolder)
{
    private static readonly TimeSpan s_longestDownload = TimeSpan.FromMinutes(5);
    private static readonly bool s_isWindows = OperatingSystem.IsWindows();

    /// <summary>The folder that keeps the archive between test runs.</summary>
    public static string DefaultCacheFolder { get; } = Path.Combine(Folder, ".cache");

    /// <summary>The full path of <c>test/openbao</c>.</summary>
    private static string Folder => typeof(OpenBaoDownload).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Single(attribute => attribute.Key == "OpenBaoDirectory")
        .Value!; // The project file always sets it.

    /// <summary>Unpacks the program, after it downloaded the archive when the cache does not have the right one.</summary>
    /// <param name="targetFolder">The folder for the program. It must exist.</param>
    /// <param name="cancellationToken">Cancels the download.</param>
    /// <returns>The full path of the program.</returns>
    /// <exception cref="InvalidOperationException">
    /// The download failed, or the archive has another hash or no program in it. The message names the address.
    /// </exception>
    public async Task<string> UnpackAsync(string targetFolder, CancellationToken cancellationToken)
    {
        (Uri address, string expectedHash) = ReadRelease();
        Directory.CreateDirectory(cacheFolder);
        string archivePath = Path.Combine(cacheFolder, Path.GetFileName(address.LocalPath));

        if (await OpenCheckedAsync(archivePath, expectedHash, cancellationToken) is not { } archive)
        {
            await DownloadAsync(address, expectedHash, archivePath, cancellationToken);
            archive = await OpenCheckedAsync(archivePath, expectedHash, cancellationToken)
                ?? throw new InvalidOperationException($"The OpenBao archive {archivePath} changed after it was checked.");
        }

        // The file stays open from the check to the end, so what is unpacked is what was checked.
        await using (archive)
        {
            string programPath = Path.Combine(targetFolder, s_isWindows ? "bao.exe" : "bao");
            await UnpackProgramAsync(archive, programPath, cancellationToken);

            return File.Exists(programPath)
                ? programPath
                : throw new InvalidOperationException($"The OpenBao archive from {address} holds no {Path.GetFileName(programPath)}.");
        }
    }

    private static (Uri Address, string Hash) ReadRelease()
    {
        string archive = s_isWindows ? "windows_amd64.zip" : "linux_amd64.tar.gz";
        if (RuntimeInformation.OSArchitecture is not Architecture.X64 || !(s_isWindows || OperatingSystem.IsLinux()))
        {
            throw new PlatformNotSupportedException("The OpenBao tests run on Windows x64 and Linux x64 only.");
        }

        var release = JsonElement.Parse(File.ReadAllBytes(Path.Combine(Folder, "openbao.json")));
        string? version = release.GetProperty("version").GetString();
        string hash = release.GetProperty("sha256").GetProperty(archive).GetString()
            ?? throw new InvalidOperationException($"openbao.json has no hash for {archive}.");

        return (
            new Uri($"https://github.com/openbao/openbao/releases/download/v{version}/openbao_{version}_{archive}"),
            hash);
    }

    /// <summary>Opens the file when it exists and has the right hash. Otherwise gives null.</summary>
    private static async Task<FileStream?> OpenCheckedAsync(string path, string expectedHash, CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        FileStream file = File.OpenRead(path);
        string hash = Convert.ToHexString(await SHA256.HashDataAsync(file, cancellationToken));
        if (hash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
        {
            file.Position = 0;
            return file;
        }

        await file.DisposeAsync();
        return null;
    }

    private static async Task UnpackProgramAsync(FileStream archive, string programPath, CancellationToken cancellationToken)
    {
        string name = Path.GetFileName(programPath);
        if (s_isWindows)
        {
            await using var zip = new ZipArchive(archive, ZipArchiveMode.Read, leaveOpen: true);
            if (zip.GetEntry(name) is { } program)
            {
                await program.ExtractToFileAsync(programPath, cancellationToken);
            }

            return;
        }

        await using var gzip = new GZipStream(archive, CompressionMode.Decompress, leaveOpen: true);
        await using var tar = new TarReader(gzip);
        while (await tar.GetNextEntryAsync(cancellationToken: cancellationToken) is { } entry)
        {
            if (entry.Name == name && entry.EntryType is TarEntryType.RegularFile)
            {
                // This also sets the file mode of the entry, so the program can run.
                await entry.ExtractToFileAsync(programPath, overwrite: false, cancellationToken);
                return;
            }
        }
    }

    private async Task DownloadAsync(Uri address, string expectedHash, string archivePath, CancellationToken cancellationToken)
    {
        // Another run can do the same at this moment, so each one writes its own file and moves it when it is right.
        string partPath = $"{archivePath}.{Guid.NewGuid():N}.part";
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(s_longestDownload);
            string hash;
            try
            {
                hash = await SaveAsync(address, partPath, timeout.Token);
            }
            catch (Exception e) when (e is HttpRequestException or IOException
                || (e is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                throw new InvalidOperationException($"The download of OpenBao from {address} failed: {e.Message}", e);
            }

            if (!hash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"The OpenBao archive from {address} has the SHA-256 {hash}, but test/openbao/openbao.json expects {expectedHash}.");
            }

            File.Move(partPath, archivePath, overwrite: true);
        }
        finally
        {
            File.Delete(partPath);
        }
    }

    private async Task<string> SaveAsync(Uri address, string path, CancellationToken cancellationToken)
    {
        using var client = new HttpClient(handler, disposeHandler: false);
        using HttpResponseMessage response =
            await client.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();
        await using var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite);
        await response.Content.CopyToAsync(file, cancellationToken);
        file.Position = 0;

        return Convert.ToHexString(await SHA256.HashDataAsync(file, cancellationToken));
    }
}
