using System.Security.Cryptography;
using System.Text;
using Cdax.Identity.Signing;

namespace Cdax.Identity.Signing;

/// <summary>
/// Reference <see cref="ISigningKeyService"/>: engines, a sealer, a store and an audit sink. Private keys exist in memory only
/// for the length of one sign and are sealed under the key-encryption key everywhere else.
/// </summary>
public sealed partial class SigningKeyService : ISigningKeyService, IDisposable
{
    private readonly Dictionary<SigningAlgorithm, ISigningAlgorithmEngine> _engines;
    private readonly IKeySealer _sealer;
    private readonly ISigningKeyStore _store;
    private readonly ISigningAuditSink _audit;
    private readonly ISigningApprovalGate? _gate;
    private readonly SigningKeyOptions _options;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _writes = new(1, 1);

    /// <summary>Creates the service.</summary>
    public SigningKeyService(
        IEnumerable<ISigningAlgorithmEngine> engines,
        IKeySealer sealer,
        ISigningKeyStore store,
        ISigningAuditSink audit,
        ISigningApprovalGate? gate = null,
        SigningKeyOptions? options = null,
        TimeProvider? clock = null)
    {
        _engines = engines.ToDictionary(e => e.Algorithm);
        _sealer = sealer;
        _store = store;
        _audit = audit;
        _gate = gate;
        _options = options ?? new SigningKeyOptions();
        _clock = clock ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public void Dispose() => _writes.Dispose();

    /// <summary>True for a name of 1 to 64 lowercase letters, digits, dots, dashes or underscores, starting with a letter.</summary>
    public static bool IsValidPurpose(string? purpose) =>
        purpose is { Length: > 0 and <= 64 } && PurposePattern().IsMatch(purpose);

    [System.Text.RegularExpressions.GeneratedRegex("^[a-z][a-z0-9._-]*$", System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex PurposePattern();

    /// <inheritdoc />
    public async Task<SigningKeyInfo> CreateAsync(string purpose, SigningAlgorithm algorithm, string actor, CancellationToken ct)
    {
        await _writes.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await RequirePurposeAsync(SigningOperation.Create, purpose, algorithm, actor, ct).ConfigureAwait(false);
            if ((await _store.ListAsync(purpose, ct).ConfigureAwait(false)).Count > 0)
            {
                throw await RefuseAsync(SigningOperation.Create, purpose, 0, algorithm, actor, SigningFailure.AlreadyExists, ct).ConfigureAwait(false);
            }

            return await AddVersionAsync(SigningOperation.Create, purpose, 1, algorithm, actor, ct).ConfigureAwait(false);
        }
        finally
        {
            _writes.Release();
        }
    }

    /// <inheritdoc />
    public async Task<SigningKeyInfo> RotateAsync(string purpose, string actor, CancellationToken ct)
    {
        await _writes.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await RequirePurposeAsync(SigningOperation.Rotate, purpose, null, actor, ct).ConfigureAwait(false);
            var live = await LiveAsync(SigningOperation.Rotate, purpose, actor, ct).ConfigureAwait(false);
            if (_options.RotateRequiresApproval)
            {
                await RequireApprovalAsync(SigningOperation.Rotate, purpose, live.Info, actor, ct).ConfigureAwait(false);
            }

            var next = await AddVersionAsync(SigningOperation.Rotate, purpose, live.Info.Version + 1, live.Info.Algorithm, actor, ct).ConfigureAwait(false);
            await _store.RetireAsync(purpose, live.Info.Version, next.CreatedAt, ct).ConfigureAwait(false);
            return next;
        }
        finally
        {
            _writes.Release();
        }
    }

    /// <inheritdoc />
    public async Task<SigningResult> SignAsync(string purpose, ReadOnlyMemory<byte> data, string actor, CancellationToken ct)
    {
        await RequirePurposeAsync(SigningOperation.Sign, purpose, null, actor, ct).ConfigureAwait(false);
        var live = await LiveAsync(SigningOperation.Sign, purpose, actor, ct).ConfigureAwait(false);
        var info = live.Info;
        byte[] privateKey;
        try
        {
            privateKey = await _sealer.UnsealAsync(live.SealedPrivateKey, Aad(info.Purpose, info.Version, info.Algorithm), ct).ConfigureAwait(false);
        }
        catch (CryptographicException)
        {
            throw await RefuseAsync(SigningOperation.Sign, purpose, info.Version, info.Algorithm, actor, SigningFailure.UnsealFailed, ct).ConfigureAwait(false);
        }

        byte[] signature;
        try
        {
            signature = Engine(info.Algorithm).Sign(privateKey, data.Span);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }

        await WriteAuditAsync(SigningOperation.Sign, info, actor, "ok", Hex(SHA256.HashData(data.Span)), ct).ConfigureAwait(false);
        return new SigningResult(purpose, info.Version, info.Algorithm, signature);
    }

    /// <inheritdoc />
    public async Task<bool> VerifyAsync(string purpose, ReadOnlyMemory<byte> data, ReadOnlyMemory<byte> signature, int? version, CancellationToken ct)
    {
        if (!IsValidPurpose(purpose))
        {
            return false;
        }

        foreach (var key in await _store.ListAsync(purpose, ct).ConfigureAwait(false))
        {
            if ((version is null || key.Info.Version == version)
                && _engines.TryGetValue(key.Info.Algorithm, out var engine)
                && engine.Verify(key.Info.PublicKey, data.Span, signature.Span))
            {
                return true;
            }
        }

        return false;
    }

    /// <inheritdoc />
    public async Task<SigningKeyInfo> GetPublicKeyAsync(string purpose, string actor, CancellationToken ct)
    {
        await RequirePurposeAsync(SigningOperation.ExportPublic, purpose, null, actor, ct).ConfigureAwait(false);
        var live = await LiveAsync(SigningOperation.ExportPublic, purpose, actor, ct).ConfigureAwait(false);
        await ExportApprovalAsync(purpose, live.Info, actor, ct).ConfigureAwait(false);
        await WriteAuditAsync(SigningOperation.ExportPublic, live.Info, actor, "ok", string.Empty, ct).ConfigureAwait(false);
        return live.Info;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<SigningKeyInfo>> ListAsync(string purpose, string actor, CancellationToken ct)
    {
        await RequirePurposeAsync(SigningOperation.ExportPublic, purpose, null, actor, ct).ConfigureAwait(false);
        var all = await _store.ListAsync(purpose, ct).ConfigureAwait(false);
        if (all.Count == 0)
        {
            throw await RefuseAsync(SigningOperation.ExportPublic, purpose, 0, null, actor, SigningFailure.NoSuchKey, ct).ConfigureAwait(false);
        }

        var live = all[^1].Info;
        await ExportApprovalAsync(purpose, live, actor, ct).ConfigureAwait(false);
        await WriteAuditAsync(SigningOperation.ExportPublic, live, actor, "ok", string.Empty, ct).ConfigureAwait(false);
        return [.. all.Select(k => k.Info)];
    }

    private async Task ExportApprovalAsync(string purpose, SigningKeyInfo info, string actor, CancellationToken ct)
    {
        if (_options.ExportRequiresApproval)
        {
            await RequireApprovalAsync(SigningOperation.ExportPublic, purpose, info, actor, ct).ConfigureAwait(false);
        }
    }

    private async Task<SigningKeyInfo> AddVersionAsync(SigningOperation op, string purpose, int version, SigningAlgorithm algorithm, string actor, CancellationToken ct)
    {
        if (!_engines.TryGetValue(algorithm, out var engine))
        {
            throw await RefuseAsync(op, purpose, version, algorithm, actor, SigningFailure.UnsupportedAlgorithm, ct).ConfigureAwait(false);
        }

        var (publicKey, privateKey) = engine.GenerateKeyPair();
        byte[] sealedKey;
        try
        {
            sealedKey = await _sealer.SealAsync(privateKey, Aad(purpose, version, algorithm), ct).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }

        var info = new SigningKeyInfo(purpose, version, algorithm, publicKey, Hex(SHA256.HashData(publicKey)), _clock.GetUtcNow(), null);
        if (!await _store.TryAddAsync(new SealedSigningKey(info, sealedKey), ct).ConfigureAwait(false))
        {
            throw await RefuseAsync(op, purpose, version, algorithm, actor, SigningFailure.AlreadyExists, ct).ConfigureAwait(false);
        }

        try
        {
            await WriteAuditAsync(op, info, actor, "ok", string.Empty, ct).ConfigureAwait(false);
        }
        catch
        {
            await _store.RemoveAsync(purpose, version, CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        return info;
    }

    private async Task<SealedSigningKey> LiveAsync(SigningOperation op, string purpose, string actor, CancellationToken ct)
    {
        var all = await _store.ListAsync(purpose, ct).ConfigureAwait(false);
        if (all.Count == 0)
        {
            throw await RefuseAsync(op, purpose, 0, null, actor, SigningFailure.NoSuchKey, ct).ConfigureAwait(false);
        }

        var live = all[^1];
        if (!live.Info.IsLive || live.SealedPrivateKey.Length == 0)
        {
            throw await RefuseAsync(op, purpose, live.Info.Version, live.Info.Algorithm, actor, SigningFailure.KeyRetired, ct).ConfigureAwait(false);
        }

        return live;
    }

    private async Task RequirePurposeAsync(SigningOperation op, string purpose, SigningAlgorithm? algorithm, string actor, CancellationToken ct)
    {
        if (!IsValidPurpose(purpose))
        {
            await TryAuditAsync(op, "invalid", 0, algorithm, actor, SigningFailure.InvalidPurpose, ct).ConfigureAwait(false);
            throw new SigningKeyException(SigningFailure.InvalidPurpose);
        }
    }

    private async Task RequireApprovalAsync(SigningOperation op, string purpose, SigningKeyInfo info, string actor, CancellationToken ct)
    {
        var approved = _gate is not null && await _gate.ApproveAsync(op, purpose, info.Version, actor, ct).ConfigureAwait(false);
        if (!approved)
        {
            throw await RefuseAsync(op, purpose, info.Version, info.Algorithm, actor, SigningFailure.ApprovalDenied, ct).ConfigureAwait(false);
        }
    }

    private async Task<SigningKeyException> RefuseAsync(SigningOperation op, string purpose, int version, SigningAlgorithm? algorithm, string actor, SigningFailure reason, CancellationToken ct)
    {
        await TryAuditAsync(op, purpose, version, algorithm, actor, reason, ct).ConfigureAwait(false);
        return new SigningKeyException(reason);
    }

    private async Task TryAuditAsync(SigningOperation op, string purpose, int version, SigningAlgorithm? algorithm, string actor, SigningFailure reason, CancellationToken ct)
    {
        try
        {
            await _audit.WriteAsync(new SigningAuditRecord(_clock.GetUtcNow(), op, purpose, version, algorithm, string.Empty, string.Empty, actor, reason.ToString()), ct).ConfigureAwait(false);
        }
        catch (Exception) when (reason != SigningFailure.AuditFailed)
        {
            // The refusal itself stands; a failing sink must not hide it.
        }
    }

    private Task WriteAuditAsync(SigningOperation op, SigningKeyInfo info, string actor, string outcome, string digest, CancellationToken ct)
    {
        var record = new SigningAuditRecord(_clock.GetUtcNow(), op, info.Purpose, info.Version, info.Algorithm, info.Fingerprint, digest, actor, outcome);
        return WriteOrFailAsync(record, ct);
    }

    private async Task WriteOrFailAsync(SigningAuditRecord record, CancellationToken ct)
    {
        try
        {
            await _audit.WriteAsync(record, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new SigningKeyException(SigningFailure.AuditFailed);
        }
    }

    private ISigningAlgorithmEngine Engine(SigningAlgorithm algorithm) =>
        _engines.TryGetValue(algorithm, out var e) ? e : throw new SigningKeyException(SigningFailure.UnsupportedAlgorithm);

    private static byte[] Aad(string purpose, int version, SigningAlgorithm algorithm) =>
        Encoding.UTF8.GetBytes($"cdax.identity.signing.v1|{purpose}|{version}|{(int)algorithm}");

    private static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);
}
