using Cdax.Identity.Passkeys;

namespace Cdax.Identity;

/// <summary>
/// In-memory <see cref="IPasskeyCredentialStore"/> for tests and single-process hosts. Revoked credentials stay stored but are
/// never returned by find, list or count, and their credential ids stay taken. All state is guarded by one lock.
/// </summary>
public sealed class InMemoryPasskeyCredentialStore : IPasskeyCredentialStore
{
    private readonly Dictionary<Guid, PasskeyCredential> _byId = [];
    private readonly Dictionary<string, Guid> _idByCredentialId = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    /// <inheritdoc />
    public Task<PasskeyCredential?> FindAsync(byte[] credentialId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credentialId);
        lock (_gate)
        {
            if (_idByCredentialId.TryGetValue(Key(credentialId), out var id)
                && _byId.TryGetValue(id, out var credential)
                && credential.RevokedAt is null)
            {
                return Task.FromResult<PasskeyCredential?>(credential);
            }
        }

        return Task.FromResult<PasskeyCredential?>(null);
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<byte[]>> CredentialIdsAsync(Guid humanId, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            IReadOnlyList<byte[]> ids = _byId.Values
                .Where(c => c.HumanId == humanId && c.RevokedAt is null)
                .Select(c => c.CredentialId)
                .ToArray();
            return Task.FromResult(ids);
        }
    }

    /// <inheritdoc />
    public Task<int> CountAsync(Guid humanId, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            return Task.FromResult(_byId.Values.Count(c => c.HumanId == humanId && c.RevokedAt is null));
        }
    }

    /// <inheritdoc />
    public Task<bool> AddAsync(PasskeyCredential credential, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        var key = Key(credential.CredentialId);
        lock (_gate)
        {
            if (_idByCredentialId.ContainsKey(key) || _byId.ContainsKey(credential.Id))
            {
                return Task.FromResult(false);
            }

            _byId.Add(credential.Id, credential);
            _idByCredentialId.Add(key, credential.Id);
            return Task.FromResult(true);
        }
    }

    /// <inheritdoc />
    public Task<bool> TryAdvanceSignCountAsync(
        Guid id,
        long expected,
        long updated,
        DateTimeOffset usedAt,
        CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            if (_byId.TryGetValue(id, out var credential)
                && credential.RevokedAt is null
                && credential.SignCount == expected)
            {
                _byId[id] = credential with { SignCount = updated };
                return Task.FromResult(true);
            }
        }

        return Task.FromResult(false);
    }

    /// <inheritdoc />
    public Task<bool> RevokeAsync(Guid id, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            if (_byId.TryGetValue(id, out var credential) && credential.RevokedAt is null)
            {
                _byId[id] = credential with { RevokedAt = now };
                return Task.FromResult(true);
            }
        }

        return Task.FromResult(false);
    }

    private static string Key(byte[] credentialId) => Convert.ToBase64String(credentialId);
}
