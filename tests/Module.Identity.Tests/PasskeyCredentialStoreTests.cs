using Cdax.Identity.Passkeys;

namespace Cdax.Identity.Tests;

public sealed class PasskeyCredentialStoreTests
{
    private static readonly DateTimeOffset _t0 = new(2026, 11, 30, 9, 0, 0, TimeSpan.Zero);

    private static PasskeyCredential Credential(Guid? id = null, Guid? humanId = null, byte[]? credentialId = null, long signCount = 0) =>
        new(
            id ?? Guid.NewGuid(),
            humanId ?? Guid.NewGuid(),
            credentialId ?? Guid.NewGuid().ToByteArray(),
            [1, 2, 3],
            signCount,
            Guid.NewGuid(),
            "Laptop",
            _t0);

    [Fact]
    public async Task Add_then_find_returns_the_credential()
    {
        var store = new InMemoryPasskeyCredentialStore();
        var credential = Credential();

        Assert.True(await store.AddAsync(credential, TestContext.Current.CancellationToken));

        Assert.Equal(credential, await store.FindAsync(credential.CredentialId, TestContext.Current.CancellationToken));
        Assert.Null(await store.FindAsync(Guid.NewGuid().ToByteArray(), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Add_rejects_a_duplicate_credential_id()
    {
        var store = new InMemoryPasskeyCredentialStore();
        var first = Credential();
        var clash = Credential(credentialId: first.CredentialId);

        Assert.True(await store.AddAsync(first, TestContext.Current.CancellationToken));
        Assert.False(await store.AddAsync(clash, TestContext.Current.CancellationToken));
        Assert.Equal(first, await store.FindAsync(first.CredentialId, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Add_rejects_a_duplicate_row_id()
    {
        var store = new InMemoryPasskeyCredentialStore();
        var first = Credential();

        Assert.True(await store.AddAsync(first, TestContext.Current.CancellationToken));
        Assert.False(await store.AddAsync(Credential(id: first.Id), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Compare_and_set_advances_only_from_the_expected_count()
    {
        var store = new InMemoryPasskeyCredentialStore();
        var credential = Credential(signCount: 5);
        await store.AddAsync(credential, TestContext.Current.CancellationToken);

        Assert.False(await store.TryAdvanceSignCountAsync(credential.Id, 4, 6, _t0, TestContext.Current.CancellationToken));
        Assert.True(await store.TryAdvanceSignCountAsync(credential.Id, 5, 6, _t0, TestContext.Current.CancellationToken));
        Assert.False(await store.TryAdvanceSignCountAsync(credential.Id, 5, 7, _t0, TestContext.Current.CancellationToken));

        var found = await store.FindAsync(credential.CredentialId, TestContext.Current.CancellationToken);
        Assert.Equal(6, found!.SignCount);
    }

    [Fact]
    public async Task Compare_and_set_on_unknown_id_is_false()
    {
        var store = new InMemoryPasskeyCredentialStore();

        Assert.False(await store.TryAdvanceSignCountAsync(Guid.NewGuid(), 0, 1, _t0, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Concurrent_assertions_on_one_counter_let_exactly_one_win()
    {
        var store = new InMemoryPasskeyCredentialStore();
        var credential = Credential(signCount: 10);
        await store.AddAsync(credential, TestContext.Current.CancellationToken);

        var results = await Task.WhenAll(Enumerable.Range(0, 64).Select(i => Task.Run(
            () => store.TryAdvanceSignCountAsync(credential.Id, 10, 11 + i, _t0, TestContext.Current.CancellationToken),
            TestContext.Current.CancellationToken)));

        Assert.Equal(1, results.Count(r => r));
        var found = await store.FindAsync(credential.CredentialId, TestContext.Current.CancellationToken);
        Assert.True(found!.SignCount > 10);
    }

    [Fact]
    public async Task Revoke_hides_the_credential_once()
    {
        var store = new InMemoryPasskeyCredentialStore();
        var credential = Credential();
        await store.AddAsync(credential, TestContext.Current.CancellationToken);

        Assert.True(await store.RevokeAsync(credential.Id, _t0.AddDays(1), TestContext.Current.CancellationToken));
        Assert.False(await store.RevokeAsync(credential.Id, _t0.AddDays(2), TestContext.Current.CancellationToken));
        Assert.False(await store.RevokeAsync(Guid.NewGuid(), _t0, TestContext.Current.CancellationToken));

        Assert.Null(await store.FindAsync(credential.CredentialId, TestContext.Current.CancellationToken));
        Assert.False(await store.TryAdvanceSignCountAsync(credential.Id, 0, 1, _t0, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Revoked_credential_id_stays_taken()
    {
        var store = new InMemoryPasskeyCredentialStore();
        var credential = Credential();
        await store.AddAsync(credential, TestContext.Current.CancellationToken);
        await store.RevokeAsync(credential.Id, _t0, TestContext.Current.CancellationToken);

        Assert.False(await store.AddAsync(Credential(credentialId: credential.CredentialId), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Count_and_ids_list_only_active_credentials_of_the_person()
    {
        var store = new InMemoryPasskeyCredentialStore();
        var human = Guid.NewGuid();
        var active = Credential(humanId: human);
        var revoked = Credential(humanId: human);
        var other = Credential();
        await store.AddAsync(active, TestContext.Current.CancellationToken);
        await store.AddAsync(revoked, TestContext.Current.CancellationToken);
        await store.AddAsync(other, TestContext.Current.CancellationToken);
        await store.RevokeAsync(revoked.Id, _t0, TestContext.Current.CancellationToken);

        Assert.Equal(1, await store.CountAsync(human, TestContext.Current.CancellationToken));
        Assert.Equal(0, await store.CountAsync(Guid.NewGuid(), TestContext.Current.CancellationToken));

        var ids = await store.CredentialIdsAsync(human, TestContext.Current.CancellationToken);
        Assert.Single(ids);
        Assert.Equal(active.CredentialId, ids[0]);
    }
}
