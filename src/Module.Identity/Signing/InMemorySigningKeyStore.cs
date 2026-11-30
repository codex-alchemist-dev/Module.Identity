using Cdax.Identity.Signing;

namespace Cdax.Identity.Signing;

/// <summary>Reference store for tests and single-process hosts. Not durable.</summary>
public sealed class InMemorySigningKeyStore : ISigningKeyStore
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, List<SealedSigningKey>> _byPurpose = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public Task<bool> TryAddAsync(SealedSigningKey key, CancellationToken ct)
    {
        lock (_gate)
        {
            if (!_byPurpose.TryGetValue(key.Info.Purpose, out var list))
            {
                _byPurpose[key.Info.Purpose] = list = [];
            }

            if (list.Exists(k => k.Info.Version == key.Info.Version))
            {
                return Task.FromResult(false);
            }

            list.Add(key);
            list.Sort((a, b) => a.Info.Version.CompareTo(b.Info.Version));
            return Task.FromResult(true);
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<SealedSigningKey>> ListAsync(string purpose, CancellationToken ct)
    {
        lock (_gate)
        {
            IReadOnlyList<SealedSigningKey> result = _byPurpose.TryGetValue(purpose, out var list) ? [.. list] : [];
            return Task.FromResult(result);
        }
    }

    /// <inheritdoc />
    public Task RetireAsync(string purpose, int version, DateTimeOffset at, CancellationToken ct)
    {
        lock (_gate)
        {
            if (_byPurpose.TryGetValue(purpose, out var list))
            {
                var i = list.FindIndex(k => k.Info.Version == version);
                if (i >= 0)
                {
                    list[i] = new SealedSigningKey(list[i].Info with { RetiredAt = at }, []);
                }
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task RemoveAsync(string purpose, int version, CancellationToken ct)
    {
        lock (_gate)
        {
            _byPurpose.GetValueOrDefault(purpose)?.RemoveAll(k => k.Info.Version == version);
        }

        return Task.CompletedTask;
    }
}
