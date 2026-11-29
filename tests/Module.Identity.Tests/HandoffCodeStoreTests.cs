using Cdax.Core;

namespace Cdax.Identity.Tests;

public sealed class HandoffCodeStoreTests
{
    private static readonly DateTimeOffset _t0 = new(2026, 11, 19, 12, 0, 0, TimeSpan.Zero);
    private static readonly SignInIdentity _who = new(Guid.NewGuid(), PrincipalKind.User, Guid.NewGuid());

    [Fact]
    public async Task Code_redeems_once()
    {
        var store = new InMemoryHandoffCodeStore();
        var code = await store.IssueAsync(_who, SignInAudiences.Admin, _t0, TestContext.Current.CancellationToken);

        Assert.Equal(_who, await store.RedeemAsync(code, SignInAudiences.Admin, _t0.AddSeconds(1), TestContext.Current.CancellationToken));
        Assert.Null(await store.RedeemAsync(code, SignInAudiences.Admin, _t0.AddSeconds(2), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Code_is_valid_until_60_seconds_and_not_at_60()
    {
        var store = new InMemoryHandoffCodeStore();
        var ok = await store.IssueAsync(_who, SignInAudiences.Native, _t0, TestContext.Current.CancellationToken);
        var late = await store.IssueAsync(_who, SignInAudiences.Native, _t0, TestContext.Current.CancellationToken);

        Assert.NotNull(await store.RedeemAsync(ok, SignInAudiences.Native, _t0.AddSeconds(59.9), TestContext.Current.CancellationToken));
        Assert.Null(await store.RedeemAsync(late, SignInAudiences.Native, _t0.AddSeconds(60), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Code_is_bound_to_its_audience_and_a_wrong_audience_burns_it()
    {
        var store = new InMemoryHandoffCodeStore();
        var native = await store.IssueAsync(_who, SignInAudiences.Native, _t0, TestContext.Current.CancellationToken);
        var admin = await store.IssueAsync(_who, SignInAudiences.Admin, _t0, TestContext.Current.CancellationToken);

        Assert.Null(await store.RedeemAsync(native, SignInAudiences.Admin, _t0, TestContext.Current.CancellationToken));
        Assert.Null(await store.RedeemAsync(native, SignInAudiences.Native, _t0, TestContext.Current.CancellationToken));
        Assert.Null(await store.RedeemAsync(admin, SignInAudiences.Native, _t0, TestContext.Current.CancellationToken));
        Assert.Null(await store.RedeemAsync(admin, SignInAudiences.Admin, _t0, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("")]
    [InlineData("nope")]
    public async Task Unknown_codes_redeem_to_null(string code)
    {
        var store = new InMemoryHandoffCodeStore();
        Assert.Null(await store.RedeemAsync(code, SignInAudiences.Admin, _t0, TestContext.Current.CancellationToken));
        Assert.Null(await store.RedeemAsync(new string('a', 5000), SignInAudiences.Admin, _t0, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Unknown_audience_is_refused_at_issue()
    {
        var store = new InMemoryHandoffCodeStore();
        await Assert.ThrowsAsync<ArgumentException>(() => store.IssueAsync(_who, "other", _t0, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Audience_set_must_not_be_empty()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => InMemoryHandoffCodeStore.WithAudiences([]));
        await Task.CompletedTask;
    }

    [Fact]
    public async Task Host_supplied_audiences_replace_the_defaults()
    {
        var store = InMemoryHandoffCodeStore.WithAudiences(["console"]);
        var code = await store.IssueAsync(_who, "console", _t0, TestContext.Current.CancellationToken);

        Assert.Equal(_who, await store.RedeemAsync(code, "console", _t0, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentException>(() => store.IssueAsync(_who, SignInAudiences.Admin, _t0, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Store_is_bounded_and_drops_expired_entries_first()
    {
        var store = new InMemoryHandoffCodeStore(capacity: 2);
        await store.IssueAsync(_who, SignInAudiences.Admin, _t0, TestContext.Current.CancellationToken);
        await store.IssueAsync(_who, SignInAudiences.Admin, _t0.AddSeconds(30), TestContext.Current.CancellationToken);

        // The first code has expired at t0+60; issuing at t0+61 must drop it, not a live code.
        await store.IssueAsync(_who, SignInAudiences.Admin, _t0.AddSeconds(61), TestContext.Current.CancellationToken);

        Assert.Equal(2, store.Count);
    }

    [Fact]
    public async Task Store_evicts_the_oldest_when_full_of_live_codes()
    {
        var store = new InMemoryHandoffCodeStore(capacity: 2);
        var first = await store.IssueAsync(_who, SignInAudiences.Admin, _t0, TestContext.Current.CancellationToken);
        await store.IssueAsync(_who, SignInAudiences.Admin, _t0.AddSeconds(10), TestContext.Current.CancellationToken);
        await store.IssueAsync(_who, SignInAudiences.Admin, _t0.AddSeconds(20), TestContext.Current.CancellationToken);

        Assert.Equal(2, store.Count);
        Assert.Null(await store.RedeemAsync(first, SignInAudiences.Admin, _t0.AddSeconds(21), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Challenge_is_single_use_and_expires()
    {
        var store = new InMemoryPasskeyChallengeStore();
        var issued = await store.IssueAsync(_t0, TestContext.Current.CancellationToken);

        Assert.Equal(issued.Challenge, await store.ConsumeAsync(issued.Id, _t0.AddSeconds(1), TestContext.Current.CancellationToken));
        Assert.Null(await store.ConsumeAsync(issued.Id, _t0.AddSeconds(2), TestContext.Current.CancellationToken));

        var expired = await store.IssueAsync(_t0, TestContext.Current.CancellationToken);
        Assert.Null(await store.ConsumeAsync(expired.Id, _t0.AddSeconds(60), TestContext.Current.CancellationToken));
    }
}
