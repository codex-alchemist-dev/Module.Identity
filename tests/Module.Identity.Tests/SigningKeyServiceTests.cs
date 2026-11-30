using System.Security.Cryptography;
using System.Text;
using Cdax.Identity.Signing;

namespace Cdax.Identity.Tests;

public sealed class SigningKeyServiceTests : IDisposable
{
    private sealed class Audit : ISigningAuditSink
    {
        public List<SigningAuditRecord> Records { get; } = [];
        public bool Fail { get; set; }
        public Task WriteAsync(SigningAuditRecord record, CancellationToken ct)
        {
            if (Fail) { throw new InvalidOperationException("sink down"); }
            Records.Add(record);
            return Task.CompletedTask;
        }
    }

    private sealed class Gate(bool answer) : ISigningApprovalGate
    {
        public List<SigningOperation> Asked { get; } = [];
        public List<int> Versions { get; } = [];
        public Task<bool> ApproveAsync(SigningOperation operation, string purpose, int version, string actor, CancellationToken ct)
        {
            Asked.Add(operation);
            Versions.Add(version);
            return Task.FromResult(answer);
        }
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private readonly Audit _audit = new();
    private readonly InMemorySigningKeyStore _store = new();
    private readonly List<SigningKeyService> _made = [];
    private static readonly byte[] _kek = RandomNumberGenerator.GetBytes(32);
    private static readonly byte[] _data = Encoding.UTF8.GetBytes("status snapshot");

    public void Dispose() => _made.ForEach(s => s.Dispose());

    private SigningKeyService Make(ISigningApprovalGate? gate = null, SigningKeyOptions? options = null, byte[]? kek = null, IEnumerable<ISigningAlgorithmEngine>? engines = null)
    {
        var s = new SigningKeyService(engines ?? [new EcdsaP256Engine()], new AesGcmKeySealer(kek ?? _kek), _store, _audit, gate, options);
        _made.Add(s);
        return s;
    }

    [Fact]
    public async Task Sign_then_verify_round_trips_and_a_changed_message_fails()
    {
        var svc = Make();
        await svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        var sig = await svc.SignAsync("export", _data, "export-module", Ct);
        Assert.Equal(64, sig.Signature.Length);
        Assert.True(await svc.VerifyAsync("export", _data, sig.Signature, null, Ct));
        Assert.False(await svc.VerifyAsync("export", Encoding.UTF8.GetBytes("other"), sig.Signature, null, Ct));
    }

    [Fact]
    public async Task Public_key_verifies_outside_the_service()
    {
        var svc = Make();
        var info = await svc.CreateAsync("status", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        var sig = await svc.SignAsync("status", _data, "status", Ct);
        Assert.True(new EcdsaP256Engine().Verify(info.PublicKey, _data, sig.Signature));
    }

    [Fact]
    public async Task Create_twice_is_refused()
    {
        var svc = Make();
        await svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        var ex = await Assert.ThrowsAsync<SigningKeyException>(() => svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct));
        Assert.Equal(SigningFailure.AlreadyExists, ex.Reason);
    }

    [Fact]
    public async Task Ed25519_is_refused_without_an_engine_and_never_falls_back()
    {
        var svc = Make();
        var ex = await Assert.ThrowsAsync<SigningKeyException>(() => svc.CreateAsync("status", SigningAlgorithm.Ed25519, "owner", Ct));
        Assert.Equal(SigningFailure.UnsupportedAlgorithm, ex.Reason);
        await Assert.ThrowsAsync<SigningKeyException>(() => svc.GetPublicKeyAsync("status", "x", Ct));
    }

    [Fact]
    public async Task Rotate_needs_an_approval_gate_and_fails_closed_without_one()
    {
        var none = Make();
        await none.CreateAsync("update", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        var ex = await Assert.ThrowsAsync<SigningKeyException>(() => none.RotateAsync("update", "owner", Ct));
        Assert.Equal(SigningFailure.ApprovalDenied, ex.Reason);

        var declined = Make(new Gate(false));
        ex = await Assert.ThrowsAsync<SigningKeyException>(() => declined.RotateAsync("update", "owner", Ct));
        Assert.Equal(SigningFailure.ApprovalDenied, ex.Reason);
        Assert.Single(await declined.ListAsync("update", "owner", Ct));
    }

    [Fact]
    public async Task Rotate_keeps_old_signatures_verifying_and_destroys_the_old_private_key()
    {
        var gate = new Gate(true);
        var svc = Make(gate);
        await svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        var old = await svc.SignAsync("export", _data, "m", Ct);
        var next = await svc.RotateAsync("export", "owner", Ct);
        Assert.Equal(2, next.Version);
        Assert.Contains(SigningOperation.Rotate, gate.Asked);
        Assert.Equal([1], gate.Versions);

        Assert.True(await svc.VerifyAsync("export", _data, old.Signature, null, Ct));
        Assert.True(await svc.VerifyAsync("export", _data, old.Signature, 1, Ct));
        Assert.False(await svc.VerifyAsync("export", _data, old.Signature, 2, Ct));
        Assert.Equal(2, (await svc.SignAsync("export", _data, "m", Ct)).Version);

        var all = await svc.ListAsync("export", "owner", Ct);
        Assert.Equal([1, 2], all.Select(k => k.Version));
        Assert.False(all[0].IsLive);
        var stored = await _store.ListAsync("export", Ct);
        Assert.Empty(stored[0].SealedPrivateKey);
    }

    [Fact]
    public async Task Stored_private_key_is_sealed_and_a_wrong_kek_cannot_sign()
    {
        var svc = Make();
        var info = await svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        var stored = (await _store.ListAsync("export", Ct))[0];
        Assert.NotEmpty(stored.SealedPrivateKey);
        Assert.DoesNotContain(info.PublicKey[^8..].ToArray(), new[] { stored.SealedPrivateKey });

        var other = Make(kek: RandomNumberGenerator.GetBytes(32));
        var ex = await Assert.ThrowsAsync<SigningKeyException>(() => other.SignAsync("export", _data, "m", Ct));
        Assert.Equal(SigningFailure.UnsealFailed, ex.Reason);
    }

    [Fact]
    public async Task A_sealed_record_moved_to_another_purpose_cannot_sign()
    {
        var svc = Make();
        await svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        var victim = (await _store.ListAsync("export", Ct))[0];
        var other = await Make().CreateAsync("status", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        await _store.RemoveAsync("status", 1, Ct);
        await _store.TryAddAsync(new SealedSigningKey(other, victim.SealedPrivateKey), Ct);
        var ex = await Assert.ThrowsAsync<SigningKeyException>(() => svc.SignAsync("status", _data, "m", Ct));
        Assert.Equal(SigningFailure.UnsealFailed, ex.Reason);
    }

    [Fact]
    public async Task Audit_records_each_step_without_key_or_message_bytes()
    {
        var svc = Make(new Gate(true));
        var info = await svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        await svc.SignAsync("export", _data, "export-module", Ct);
        await svc.GetPublicKeyAsync("export", "reader", Ct);
        await svc.RotateAsync("export", "owner", Ct);
        Assert.Equal([SigningOperation.Create, SigningOperation.Sign, SigningOperation.ExportPublic, SigningOperation.Rotate], _audit.Records.Select(r => r.Operation));
        var sign = _audit.Records[1];
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(_data)), sign.MessageDigest);
        Assert.Equal(info.Fingerprint, sign.Fingerprint);
        Assert.Equal("export-module", sign.Actor);
        Assert.All(_audit.Records, r => Assert.Equal("ok", r.Outcome));
    }

    [Fact]
    public async Task A_failing_audit_sink_undoes_create_and_blocks_signing()
    {
        var svc = Make();
        _audit.Fail = true;
        var ex = await Assert.ThrowsAsync<SigningKeyException>(() => svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct));
        Assert.Equal(SigningFailure.AuditFailed, ex.Reason);
        Assert.Empty(await _store.ListAsync("export", Ct));

        _audit.Fail = false;
        await svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        _audit.Fail = true;
        ex = await Assert.ThrowsAsync<SigningKeyException>(() => svc.SignAsync("export", _data, "m", Ct));
        Assert.Equal(SigningFailure.AuditFailed, ex.Reason);
    }

    [Fact]
    public async Task Public_export_approval_is_a_setting()
    {
        var gate = new Gate(false);
        var svc = Make(gate, new SigningKeyOptions { ExportRequiresApproval = true });
        await svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, "owner", Ct);
        var ex = await Assert.ThrowsAsync<SigningKeyException>(() => svc.GetPublicKeyAsync("export", "reader", Ct));
        Assert.Equal(SigningFailure.ApprovalDenied, ex.Reason);
        Assert.Equal(SigningFailure.ApprovalDenied, (await Assert.ThrowsAsync<SigningKeyException>(() => svc.ListAsync("export", "reader", Ct))).Reason);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Export")]
    [InlineData("../x")]
    [InlineData("1abc")]
    public async Task Bad_purposes_are_refused(string purpose)
    {
        var svc = Make();
        var ex = await Assert.ThrowsAsync<SigningKeyException>(() => svc.CreateAsync(purpose, SigningAlgorithm.EcdsaP256Sha256, "owner", Ct));
        Assert.Equal(SigningFailure.InvalidPurpose, ex.Reason);
        Assert.False(await svc.VerifyAsync(purpose, _data, new byte[64], null, Ct));
    }

    [Fact]
    public async Task Sign_without_a_key_is_refused()
    {
        var ex = await Assert.ThrowsAsync<SigningKeyException>(() => Make().SignAsync("export", _data, "m", Ct));
        Assert.Equal(SigningFailure.NoSuchKey, ex.Reason);
    }

    [Fact]
    public void The_service_exposes_no_member_that_returns_a_private_key()
    {
        var names = typeof(ISigningKeyService).GetMethods().Select(m => m.Name).ToArray();
        Assert.DoesNotContain(names, n => n.Contains("Private", StringComparison.OrdinalIgnoreCase));
        Assert.Throws<ArgumentException>(() => new AesGcmKeySealer(new byte[16]));
    }
}
