using System.Security.Cryptography;
using System.Text;

namespace Cdax.Identity;

/// <summary>
/// In-memory <see cref="IHandoffCodeStore"/>. Codes live 60 s and redeem once. Only the SHA-256 hash is a key, so a lookup compares
/// hashes (no secret-dependent comparison) and a memory dump holds nothing replayable. The store is bounded: when full it drops
/// expired entries, then the oldest.
/// </summary>
public sealed class InMemoryHandoffCodeStore : IHandoffCodeStore
{
    /// <summary>How long a handoff code stays redeemable: 60 seconds.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(60);
    /// <summary>The default number of codes held before the oldest are evicted.</summary>
    public const int DefaultCapacity = 4096;
    /// <summary>The longest code value the store accepts, in characters.</summary>
    public const int MaxCodeLength = 256;

    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private readonly int _capacity;
    private readonly HashSet<string> _knownAudiences;

    /// <param name="capacity">The most codes held at once.</param>
    /// <remarks>
    /// Dependency injection resolves this constructor, so it takes no collection parameter (an unregistered <c>IEnumerable&lt;string&gt;</c>
    /// resolves to an empty one). Use <see cref="WithAudiences"/> to set the audiences.
    /// </remarks>
    public InMemoryHandoffCodeStore(int capacity = DefaultCapacity)
        : this(capacity, new HashSet<string>(StringComparer.Ordinal) { SignInAudiences.Admin, SignInAudiences.Native })
    {
    }

    private InMemoryHandoffCodeStore(int capacity, HashSet<string> knownAudiences)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        _capacity = capacity;
        _knownAudiences = knownAudiences;
    }

    /// <summary>A store that issues codes only for <paramref name="audiences"/>.</summary>
    /// <param name="audiences">The audiences that may be issued. Must not be empty.</param>
    /// <param name="capacity">The most codes held at once.</param>
    public static InMemoryHandoffCodeStore WithAudiences(IEnumerable<string> audiences, int capacity = DefaultCapacity)
    {
        ArgumentNullException.ThrowIfNull(audiences);
        var set = new HashSet<string>(audiences, StringComparer.Ordinal);
        ArgumentOutOfRangeException.ThrowIfEqual(set.Count, 0);
        return new InMemoryHandoffCodeStore(capacity, set);
    }

    /// <summary>The number of codes held, for tests.</summary>
    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _entries.Count;
            }
        }
    }

    /// <summary>Issues a code bound to <paramref name="audience"/>. The code is returned once; only its SHA-256 hash is stored.</summary>
    public Task<string> IssueAsync(SignInIdentity identity, string audience, DateTimeOffset now, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (!_knownAudiences.Contains(audience))
        {
            throw new ArgumentException("Unknown audience.", nameof(audience));
        }

        var code = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        var key = Hash(code);
        lock (_gate)
        {
            if (_entries.Count >= _capacity)
            {
                Evict(now);
            }

            _entries[key] = new Entry(identity, audience, now + Lifetime);
        }

        return Task.FromResult(code);
    }

    /// <summary>Redeems a code for <paramref name="audience"/>. Returns null and burns the code on an audience mismatch, expiry or reuse.</summary>
    public Task<SignInIdentity?> RedeemAsync(string code, string audience, DateTimeOffset now, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(code) || code.Length > MaxCodeLength)
        {
            return Task.FromResult<SignInIdentity?>(null);
        }

        var key = Hash(code);
        Entry? entry;
        lock (_gate)
        {
            // Removed before any check: a wrong-audience or late attempt burns the code as well.
            entry = _entries.Remove(key, out var found) ? found : null;
        }

        if (entry is null || now >= entry.Expiry || !string.Equals(entry.Audience, audience, StringComparison.Ordinal))
        {
            return Task.FromResult<SignInIdentity?>(null);
        }

        return Task.FromResult<SignInIdentity?>(entry.Identity);
    }

    private void Evict(DateTimeOffset now)
    {
        foreach (var key in _entries.Where(kv => now >= kv.Value.Expiry).Select(kv => kv.Key).ToArray())
        {
            _entries.Remove(key);
        }

        while (_entries.Count >= _capacity)
        {
            var oldest = _entries.MinBy(kv => kv.Value.Expiry).Key;
            _entries.Remove(oldest);
        }
    }

    private static string Hash(string code) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code)));

    private sealed record Entry(SignInIdentity Identity, string Audience, DateTimeOffset Expiry);
}
