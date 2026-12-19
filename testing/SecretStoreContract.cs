namespace Keep.Testing;

/// <summary>
/// The behaviour Keep relies on from an <see cref="ISecretStore"/>. Call <see cref="VerifyAsync"/> from one test in your own test
/// project (any test framework); it throws <see cref="ContractViolationException"/> listing every failed check.
/// </summary>
/// <remarks>
/// Every check uses unique secret references and principals, so a durable store shared between runs is fine. The factory is called
/// once per check and may return the same store each time.
/// </remarks>
public static class SecretStoreContract
{
    public static Task VerifyAsync(Func<ISecretStore> create, CancellationToken ct = default) =>
        Check.RunAllAsync("ISecretStore", Checks(create, ct));

    private static string Unique(string prefix) => $"{prefix}-{Guid.NewGuid():N}";

    private static StoredSecret Secret(string secretRef, long etag, params byte[][] envelopes)
    {
        var versions = envelopes.Select((e, i) => new StoredVersion(
            i + 1, e, i == envelopes.Length - 1 ? SecretVersionStatus.Current : SecretVersionStatus.Rotated,
            new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero).AddDays(i), null)).ToList();
        return new StoredSecret(secretRef, envelopes.Length, versions, false, etag);
    }

    private static IEnumerable<(string, Func<Task>)> Checks(Func<ISecretStore> create, CancellationToken ct)
    {
        yield return ("Get returns null for a reference that does not exist", async () =>
        {
            Check.That(await create().GetAsync(Unique("missing"), ct) is null, "GetAsync must return null for an unknown reference.");
        });

        yield return ("TryCreate stores a secret and Get returns exactly what was stored", async () =>
        {
            var store = create(); var r = Unique("secret");
            Check.That(await store.TryCreateAsync(Secret(r, 1, [1, 2, 3]), ct), "TryCreateAsync must return true for a new reference.");
            var got = await store.GetAsync(r, ct);
            Check.That(got is not null, "GetAsync must return the secret that was created.");
            Check.That(got!.Ref == r && got.CurrentVersion == 1 && got.Etag == 1 && !got.Revoked, "Ref, CurrentVersion, Etag and Revoked must round-trip.");
            Check.That(got.Versions.Count == 1 && got.Versions[0].Envelope.SequenceEqual(new byte[] { 1, 2, 3 }), "The envelope bytes must round-trip unchanged.");
            Check.That(got.Versions[0].Status == SecretVersionStatus.Current, "The version status must round-trip.");
        });

        yield return ("TryCreate refuses an existing reference and keeps the original", async () =>
        {
            var store = create(); var r = Unique("secret");
            await store.TryCreateAsync(Secret(r, 1, [1]), ct);
            Check.That(!await store.TryCreateAsync(Secret(r, 9, [9]), ct), "TryCreateAsync must return false when the reference already exists.");
            var got = await store.GetAsync(r, ct);
            Check.That(got!.Etag == 1 && got.Versions[0].Envelope.SequenceEqual(new byte[] { 1 }), "A refused create must not change the stored secret.");
        });

        yield return ("TryReplace succeeds only when the expected etag matches", async () =>
        {
            var store = create(); var r = Unique("secret");
            await store.TryCreateAsync(Secret(r, 1, [1]), ct);
            Check.That(await store.TryReplaceAsync(Secret(r, 2, [1], [2]), 1, ct), "TryReplaceAsync must succeed when the expected etag equals the stored etag.");
            var got = await store.GetAsync(r, ct);
            Check.That(got!.Etag == 2 && got.CurrentVersion == 2 && got.Versions.Count == 2, "A successful replace must store the new secret.");
            Check.That(!await store.TryReplaceAsync(Secret(r, 3, [1], [3]), 1, ct), "TryReplaceAsync must return false for a stale etag.");
            Check.That((await store.GetAsync(r, ct))!.Etag == 2, "A refused replace must not change the stored secret.");
            Check.That(await store.TryReplaceAsync(Secret(r, 3, [1], [3]), 2, ct), "TryReplaceAsync must succeed again with the new etag.");
        });

        yield return ("TryReplace refuses a reference that does not exist", async () =>
        {
            var store = create(); var r = Unique("missing");
            Check.That(!await store.TryReplaceAsync(Secret(r, 2, [1]), 1, ct), "TryReplaceAsync must return false for an unknown reference.");
            Check.That(await store.GetAsync(r, ct) is null, "A refused replace must not create the secret.");
        });

        yield return ("ListRefs includes every created reference", async () =>
        {
            var store = create(); var a = Unique("a"); var b = Unique("b");
            await store.TryCreateAsync(Secret(a, 1, [1]), ct);
            await store.TryCreateAsync(Secret(b, 1, [1]), ct);
            var refs = await store.ListRefsAsync(ct);
            Check.That(refs.Contains(a) && refs.Contains(b), "ListRefsAsync must include every created reference.");
        });

        yield return ("Exactly one of many concurrent replaces with the same etag wins", async () =>
        {
            var store = create(); var r = Unique("secret");
            await store.TryCreateAsync(Secret(r, 1, [1]), ct);
            var results = await Task.WhenAll(Enumerable.Range(0, 16).Select(i =>
                Task.Run(() => store.TryReplaceAsync(Secret(r, 2, [1], [(byte)(10 + i)]), 1, ct), ct)));
            Check.That(results.Count(x => x) == 1, $"Exactly one concurrent replace may succeed, but {results.Count(x => x)} did. The etag compare and the write must be atomic.");
        });

        yield return ("Grants are per principal and per secret", async () =>
        {
            var store = create(); var a = Unique("a"); var b = Unique("b"); var p1 = Unique("p1"); var p2 = Unique("p2");
            await store.AddGrantAsync(p1, a, ct);
            Check.That(await store.HasGrantAsync(p1, a, ct), "HasGrantAsync must be true after AddGrantAsync.");
            Check.That(!await store.HasGrantAsync(p2, a, ct), "A grant must not apply to another principal.");
            Check.That(!await store.HasGrantAsync(p1, b, ct), "A grant must not apply to another secret.");
            await store.RemoveGrantAsync(p1, a, ct);
            Check.That(!await store.HasGrantAsync(p1, a, ct), "HasGrantAsync must be false after RemoveGrantAsync.");
        });

        yield return ("Adding the same grant twice lists it once, in ordinal order", async () =>
        {
            var store = create(); var a = Unique("a"); var id = Guid.NewGuid().ToString("N");
            string p1 = $"{id}-1", p2 = $"{id}-2";
            await store.AddGrantAsync(p2, a, ct);
            await store.AddGrantAsync(p1, a, ct);
            await store.AddGrantAsync(p1, a, ct);
            var grants = await store.ListGrantsAsync(a, ct);
            Check.That(grants.SequenceEqual(new[] { p1, p2 }), "ListGrantsAsync must return each principal once, ordered ordinally.");
        });

        yield return ("RemoveAllGrants removes the grants of one secret only", async () =>
        {
            var store = create(); var a = Unique("a"); var b = Unique("b"); var p1 = Unique("p1"); var p2 = Unique("p2");
            await store.AddGrantAsync(p1, a, ct); await store.AddGrantAsync(p2, a, ct); await store.AddGrantAsync(p1, b, ct);
            await store.RemoveAllGrantsAsync(a, ct);
            Check.That((await store.ListGrantsAsync(a, ct)).Count == 0, "RemoveAllGrantsAsync must remove every grant of the secret.");
            Check.That(await store.HasGrantAsync(p1, b, ct), "RemoveAllGrantsAsync must leave other secrets' grants alone.");
        });

        yield return ("Removing a grant that does not exist does not fail", async () =>
        {
            await create().RemoveGrantAsync(Unique("nobody"), Unique("nothing"), ct);
        });
    }
}
