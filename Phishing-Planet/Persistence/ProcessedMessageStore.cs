using System.Text.Json;
using MailKit;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Phishing_Planet.Options;

namespace Phishing_Planet.Persistence;

public sealed class ProcessedMessageStore(
    IOptions<ProcessedMessageStoreOptions> options,
    ILogger<ProcessedMessageStore> logger)
    : IProcessedMessageStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly ProcessedMessageStoreOptions _options = options.Value;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private StoreFile? _state;

    public async Task<IReadOnlySet<UniqueId>> LoadAsync(
        ProcessedMailboxKey key,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = await GetStateAsync(cancellationToken).ConfigureAwait(false);

            var entry = state.Mailboxes.FirstOrDefault(
                m => m.Mailbox == key.Mailbox && m.UidValidity == key.UidValidity);

            if (entry is null)
                return new HashSet<UniqueId>();

            return entry.ProcessedUids.Select(id => new UniqueId(id)).ToHashSet();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveAsync(
        ProcessedMailboxKey key,
        IEnumerable<UniqueId> processedUids,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(processedUids);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = await GetStateAsync(cancellationToken).ConfigureAwait(false);
            
            state.Mailboxes.RemoveAll(m => m.Mailbox == key.Mailbox);

            var uids = processedUids
                .Select(uid => uid.Id)
                .Distinct()
                .Order()
                .ToList();

            if (uids.Count > 0)
            {
                state.Mailboxes.Add(new MailboxEntry
                {
                    Mailbox = key.Mailbox,
                    UidValidity = key.UidValidity,
                    ProcessedUids = uids,
                    UpdatedAt = DateTimeOffset.UtcNow
                });
            }

            await WriteAsync(state, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<StoreFile> GetStateAsync(CancellationToken cancellationToken)
    {
        if (_state is not null)
            return _state;

        var path = Path.GetFullPath(_options.FilePath);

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
                "State file {Path} is not valid JSON; starting with empty processed-message state.",
                path);

            _state = new StoreFile();
        }

        return _state;
    }

    private async Task WriteAsync(StoreFile state, CancellationToken cancellationToken)
    {
        var path = Path.GetFullPath(_options.FilePath);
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

        public List<MailboxEntry> Mailboxes { get; set; } = [];
    }

    private sealed class MailboxEntry
    {
        public string Mailbox { get; set; } = string.Empty;

        public uint UidValidity { get; set; }

        public List<uint> ProcessedUids { get; set; } = [];

        public DateTimeOffset UpdatedAt { get; set; }
    }
}
