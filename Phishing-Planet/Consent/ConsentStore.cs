using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Phishing_Planet.Options;

namespace Phishing_Planet.Consent;

public sealed class ConsentStore(
    IOptions<ConsentOptions> options,
    ILogger<ConsentStore> logger)
    : IConsentStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly ConsentOptions _options = options.Value;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private StoreFile? _state;

    public async Task<ConsentRecord?> FindAsync(
        string emailAddress,
        CancellationToken cancellationToken = default)
    {
        var address = Normalize(emailAddress);
        if (address.Length == 0)
            return null;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = await GetStateAsync(cancellationToken).ConfigureAwait(false);

            var entry = state.Senders.FirstOrDefault(s => s.Address == address);

            return entry is null
                ? null
                : new ConsentRecord(
                    entry.Address,
                    entry.Status,
                    entry.ConsentVersion,
                    entry.UpdatedAt);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveAsync(
        ConsentRecord record,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);

        var address = Normalize(record.Address);
        if (address.Length == 0)
            throw new ArgumentException("A sender address is required.", nameof(record));

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = await GetStateAsync(cancellationToken).ConfigureAwait(false);

            state.Senders.RemoveAll(s => s.Address == address);
            state.Senders.Add(new SenderEntry
            {
                Address = address,
                Status = record.Status,
                ConsentVersion = record.ConsentVersion,
                UpdatedAt = record.UpdatedAt
            });

            await WriteAsync(state, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private static string Normalize(string? emailAddress) =>
        (emailAddress ?? string.Empty).Trim().ToLowerInvariant();

    private async Task<StoreFile> GetStateAsync(CancellationToken cancellationToken)
    {
        if (_state is not null)
            return _state;

        var path = Path.GetFullPath(_options.StorePath);

        if (!File.Exists(path))
            return _state = new StoreFile();

        try
        {
            await using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read);

            _state = await JsonSerializer
                .DeserializeAsync<StoreFile>(stream, JsonOptions, cancellationToken)
                .ConfigureAwait(false)
                ?? new StoreFile();
        }
        catch (JsonException exception)
        {
            logger.LogWarning(
                exception,
                "Consent state file {Path} is not valid JSON; starting with empty consent state.",
                path);

            _state = new StoreFile();
        }

        return _state;
    }

    private async Task WriteAsync(StoreFile state, CancellationToken cancellationToken)
    {
        var path = Path.GetFullPath(_options.StorePath);
        var directory = Path.GetDirectoryName(path);

        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";

        try
        {
            await using (var stream = new FileStream(
                             tempPath,
                             FileMode.CreateNew,
                             FileAccess.Write,
                             FileShare.None))
            {
                await JsonSerializer
                    .SerializeAsync(stream, state, JsonOptions, cancellationToken)
                    .ConfigureAwait(false);
            }

            File.Move(tempPath, path, overwrite: true);
        }
        finally
        {
            TryDelete(tempPath);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (IOException)
        {
            
        }
    }

    private sealed class StoreFile
    {
        public int Version { get; set; } = 1;
        public List<SenderEntry> Senders { get; set; } = [];
    }

    private sealed class SenderEntry
    {
        public string Address { get; set; } = string.Empty;
        public ConsentStatus Status { get; set; }
        public string ConsentVersion { get; set; } = string.Empty;
        public DateTimeOffset UpdatedAt { get; set; }
    }
}
