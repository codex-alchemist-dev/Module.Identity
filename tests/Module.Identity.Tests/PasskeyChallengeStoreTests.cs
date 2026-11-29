namespace Cdax.Identity.Tests;

public sealed class PasskeyChallengeStoreTests
{
    private static readonly DateTimeOffset _t0 = new(2026, 11, 29, 9, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Challenge_is_consumed_once()
    {
        var store = new InMemoryPasskeyChallengeStore();
        var issued = await store.IssueAsync(_t0, TestContext.Current.CancellationToken);

        Assert.Equal(issued.Challenge, await store.ConsumeAsync(issued.Id, _t0.AddSeconds(1), TestContext.Current.CancellationToken));
        Assert.Null(await store.ConsumeAsync(issued.Id, _t0.AddSeconds(2), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Challenge_expires_at_60_seconds()
    {
        var store = new InMemoryPasskeyChallengeStore();
        var issued = await store.IssueAsync(_t0, TestContext.Current.CancellationToken);

        Assert.Equal(_t0.AddSeconds(60), issued.ExpiresAt);
        Assert.Null(await store.ConsumeAsync(issued.Id, _t0.AddSeconds(60), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Unknown_or_malformed_id_returns_null()
    {
        var store = new InMemoryPasskeyChallengeStore();

        Assert.Null(await store.ConsumeAsync("no-such-id", _t0, TestContext.Current.CancellationToken));
        Assert.Null(await store.ConsumeAsync(string.Empty, _t0, TestContext.Current.CancellationToken));
        Assert.Null(await store.ConsumeAsync(new string('a', 65), _t0, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Issued_challenges_are_distinct_and_base64url()
    {
        var store = new InMemoryPasskeyChallengeStore();
        var a = await store.IssueAsync(_t0, TestContext.Current.CancellationToken);
        var b = await store.IssueAsync(_t0, TestContext.Current.CancellationToken);

        Assert.NotEqual(a.Id, b.Id);
        Assert.NotEqual(a.Challenge, b.Challenge);
        Assert.Equal(43, a.Challenge.Length);
        Assert.DoesNotContain('+', a.Challenge);
        Assert.DoesNotContain('/', a.Challenge);
        Assert.DoesNotContain('=', a.Challenge);
    }

    [Fact]
    public async Task Full_store_evicts_the_soonest_expiring_challenge()
    {
        var store = new InMemoryPasskeyChallengeStore(capacity: 2);
        var first = await store.IssueAsync(_t0, TestContext.Current.CancellationToken);
        var second = await store.IssueAsync(_t0.AddSeconds(5), TestContext.Current.CancellationToken);
        var third = await store.IssueAsync(_t0.AddSeconds(6), TestContext.Current.CancellationToken);

        Assert.Null(await store.ConsumeAsync(first.Id, _t0.AddSeconds(6), TestContext.Current.CancellationToken));
        Assert.NotNull(await store.ConsumeAsync(second.Id, _t0.AddSeconds(6), TestContext.Current.CancellationToken));
        Assert.NotNull(await store.ConsumeAsync(third.Id, _t0.AddSeconds(6), TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Capacity_must_be_positive()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryPasskeyChallengeStore(0));
    }
}
