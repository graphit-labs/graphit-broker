//! The persistent embedding cache on every backend: compact vectors keyed by space, input
//! type and input digest; first writes kept; batched last use; expiry; LRU eviction by
//! entries and bytes; counters summed in the database.
use broker_control::{
    CachedEmbedding, EmbeddingCache, EmbeddingCacheEntry, EmbeddingCacheSettings,
    EmbeddingCounters,
    EmbeddingInputType::{Document, Query},
    EmbeddingSpace,
    db::Value,
};
use broker_test_support::{backend::Backend, backend_test, control::Fixture};
use std::{sync::Arc, time::Duration};

backend_test!(
    entries_are_compact_ordered_and_never_overwritten,
    spaces_and_input_types_never_share_entries,
    expired_entries_are_swept_by_last_use,
    least_recently_used_entries_are_evicted_to_fit,
    counters_are_summed_per_space_across_replicas,
    concurrent_writers_of_the_same_inputs_both_succeed,
);

fn space(tag: u8, dimensions: usize) -> EmbeddingSpace {
    EmbeddingSpace {
        hash: [tag; 32],
        space_id: format!("{tag:064x}"),
        protocol: "openai-compatible".into(),
        model: "embed".into(),
        revision: "r1".into(),
        recipe: "retrieval-v1".into(),
        dimensions,
    }
}
fn settings() -> EmbeddingCacheSettings {
    EmbeddingCacheSettings {
        flush_interval: Duration::from_secs(3600),
        ..EmbeddingCacheSettings::default()
    }
}
fn cache(f: &Fixture, settings: EmbeddingCacheSettings) -> EmbeddingCache {
    EmbeddingCache::new(&f.control, settings).unwrap()
}
fn input(tag: u8) -> [u8; 32] {
    [tag; 32]
}
fn entry(tag: u8, vector: &[f32]) -> EmbeddingCacheEntry<'_> {
    EmbeddingCacheEntry {
        input: input(tag),
        vector,
        tokens: Some(u64::from(tag)),
    }
}
fn hit(vector: &[f32], tokens: u8) -> Option<CachedEmbedding> {
    Some(CachedEmbedding {
        vector: vector.to_vec(),
        tokens: Some(u64::from(tokens)),
    })
}
async fn count(f: &Fixture) -> i64 {
    match f
        .scalar("SELECT COUNT(*) FROM embedding_vectors", &[])
        .await
    {
        Value::Int(count) => count,
        other => panic!("{other:?}"),
    }
}
async fn last_used(f: &Fixture, tag: u8) -> i64 {
    match f
        .scalar(
            "SELECT used_at FROM embedding_vectors WHERE input_hash=$1",
            &[hex::encode(input(tag)).into()],
        )
        .await
    {
        Value::Int(at) => at,
        other => panic!("{other:?}"),
    }
}

async fn entries_are_compact_ordered_and_never_overwritten(backend: Backend) {
    let f = Fixture::new(backend).await;
    let cache = cache(&f, settings());
    let s = space(7, 3);
    let (one, two, three) = ([1.0, 2.0, 3.0], [4.0, 5.5, -6.0], [0.0, 0.0, 1.0]);
    assert_eq!(
        cache
            .lookup(&s, Document, &[input(1), input(2)])
            .await
            .unwrap(),
        [None, None]
    );
    cache.store(&s, Document, &[entry(1, &one)]).await.unwrap();
    cache
        .store(&s, Document, &[entry(1, &three), entry(2, &two)])
        .await
        .unwrap();
    assert_eq!(
        cache
            .lookup(&s, Document, &[input(2), input(1), input(3)])
            .await
            .unwrap(),
        [hit(&two, 2), hit(&one, 1), None]
    );
    // More keys than one statement lists, in order.
    let many: Vec<[u8; 32]> = (0..150u8).map(input).collect();
    let found = cache.lookup(&s, Document, &many).await.unwrap();
    assert_eq!(found.iter().filter(|v| v.is_some()).count(), 2);
    assert_eq!(found[1], hit(&one, 1));
    assert_eq!(found[2], hit(&two, 2));
    // Little-endian f32 bytes, not JSON.
    let stored = f
        .scalar(
            "SELECT embedding FROM embedding_vectors WHERE input_hash=$1",
            &[hex::encode(input(2)).into()],
        )
        .await;
    let expected: Vec<u8> = two.iter().flat_map(|v| v.to_le_bytes()).collect();
    assert_eq!(stored, Value::Bytes(expected));
    for vector in [&[1.0, f32::NAN, 0.0][..], &[1.0, 2.0][..]] {
        let error = cache
            .store(&s, Document, &[entry(4, vector)])
            .await
            .unwrap_err();
        assert_eq!(error.code, "invalid_embedding");
    }
    // A stored vector of the wrong shape is an error, never a miss.
    f.exec(
        "UPDATE embedding_vectors SET embedding=$1",
        &[Value::Bytes(vec![0; 8])],
    )
    .await;
    assert_eq!(
        cache
            .lookup(&s, Document, &[input(1)])
            .await
            .unwrap_err()
            .code,
        "corrupt_row"
    );
    // A disabled cache neither reads nor writes.
    let off = self::cache(
        &f,
        EmbeddingCacheSettings {
            enabled: false,
            ..settings()
        },
    );
    off.store(&s, Document, &[entry(9, &one)]).await.unwrap();
    assert_eq!(off.lookup(&s, Document, &[input(9)]).await.unwrap(), [None]);
    assert_eq!(count(&f).await, 2);
}

async fn spaces_and_input_types_never_share_entries(backend: Backend) {
    let f = Fixture::new(backend).await;
    let cache = cache(&f, settings());
    let (first, second, wide) = (space(1, 2), space(2, 2), space(3, 3));
    cache
        .store(&first, Document, &[entry(1, &[1.0, 0.0])])
        .await
        .unwrap();
    assert_eq!(
        cache.lookup(&second, Document, &[input(1)]).await.unwrap(),
        [None]
    );
    assert_eq!(
        cache.lookup(&wide, Document, &[input(1)]).await.unwrap(),
        [None]
    );
    assert_eq!(
        cache.lookup(&first, Query, &[input(1)]).await.unwrap(),
        [None]
    );
    cache
        .store(&first, Query, &[entry(1, &[0.0, 1.0])])
        .await
        .unwrap();
    assert_eq!(
        cache.lookup(&first, Query, &[input(1)]).await.unwrap(),
        [hit(&[0.0, 1.0], 1)]
    );
    assert_eq!(
        cache.lookup(&first, Document, &[input(1)]).await.unwrap(),
        [hit(&[1.0, 0.0], 1)]
    );
}

async fn expired_entries_are_swept_by_last_use(backend: Backend) {
    let f = Fixture::new(backend).await;
    let ttl = Duration::from_secs(60);
    let cache = cache(&f, EmbeddingCacheSettings { ttl, ..settings() });
    let s = space(1, 2);
    cache
        .store(
            &s,
            Document,
            &[entry(1, &[1.0, 0.0]), entry(2, &[0.0, 1.0])],
        )
        .await
        .unwrap();
    let stored = last_used(&f, 1).await;
    // Reads alone write nothing; the flush records the use of entry 1.
    tokio::time::sleep(Duration::from_millis(5)).await;
    cache.lookup(&s, Document, &[input(1)]).await.unwrap();
    assert_eq!(last_used(&f, 1).await, stored);
    cache.flush().await.unwrap();
    let used = last_used(&f, 1).await;
    assert!(used > stored);
    assert_eq!(last_used(&f, 2).await, stored);
    let ttl = ttl.as_micros() as i64;
    // Just before entry 2 expires nothing goes; just after, only entry 2.
    let sweep = cache.sweep_at(stored + ttl).await.unwrap();
    assert_eq!((sweep.expired, sweep.evicted), (0, 0));
    let sweep = cache.sweep_at(stored + ttl + 1).await.unwrap();
    assert_eq!((sweep.expired, sweep.evicted), (1, 0));
    assert_eq!(
        cache.lookup(&s, Document, &[input(2)]).await.unwrap(),
        [None]
    );
    assert!(cache.lookup(&s, Document, &[input(1)]).await.unwrap()[0].is_some());
    let sweep = cache.sweep_at(used + ttl + 1).await.unwrap();
    assert_eq!(sweep.expired, 1);
    assert_eq!(count(&f).await, 0);
}

async fn least_recently_used_entries_are_evicted_to_fit(backend: Backend) {
    let f = Fixture::new(backend).await;
    let s = space(1, 4);
    let vector = [0.5f32; 4];
    let writer = cache(&f, settings());
    for tag in 1..=5 {
        writer
            .store(&s, Document, &[entry(tag, &vector)])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // Entries 1 and 2 are used again, so 3 and 4 are now the least recently used.
    writer
        .lookup(&s, Document, &[input(1), input(2)])
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let by_entries = cache(
        &f,
        EmbeddingCacheSettings {
            max_entries: 3,
            ..settings()
        },
    );
    let sweep = by_entries.sweep().await.unwrap();
    assert_eq!((sweep.expired, sweep.evicted), (0, 2));
    let left = writer
        .lookup(&s, Document, &(1..=5).map(input).collect::<Vec<_>>())
        .await
        .unwrap();
    assert_eq!(
        left.iter().map(Option::is_some).collect::<Vec<_>>(),
        [true, true, false, false, true]
    );
    // 16 bytes per vector: a 40-byte budget keeps the two most recently used.
    writer.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    writer.lookup(&s, Document, &[input(5)]).await.unwrap();
    writer.flush().await.unwrap();
    let by_bytes = cache(
        &f,
        EmbeddingCacheSettings {
            max_bytes: 40,
            ..settings()
        },
    );
    assert_eq!(by_bytes.sweep().await.unwrap().evicted, 1);
    assert_eq!(count(&f).await, 2);
    let status = by_bytes.status().await.unwrap();
    assert_eq!((status.entries, status.bytes), (2, 32));
    assert!(
        writer.lookup(&s, Document, &[input(5)]).await.unwrap()[0].is_some(),
        "the most recently used entry stays"
    );
}

async fn counters_are_summed_per_space_across_replicas(backend: Backend) {
    let f = Fixture::new(backend).await;
    let (first, second) = (cache(&f, settings()), cache(&f, settings()));
    let (a, b) = (space(1, 2), space(2, 2));
    let request = EmbeddingCounters {
        requests: 1,
        inputs: 10,
        hits: 6,
        shared: 1,
        duplicates: 2,
        misses: 1,
        saved_bytes: 900,
        saved_tokens: 90,
        upstream_bytes: 100,
        upstream_tokens: 10,
    };
    first.record(&a, request);
    first.record(&a, request);
    second.record(&a, request);
    second.record(&b, request);
    first
        .store(&a, Document, &[entry(1, &[1.0, 0.0])])
        .await
        .unwrap();
    first.flush().await.unwrap();
    second.flush().await.unwrap();
    // A second flush adds nothing more.
    first.flush().await.unwrap();
    let status = first.status().await.unwrap();
    assert_eq!((status.entries, status.bytes), (1, 8));
    assert_eq!(status.spaces.len(), 2);
    let space_a = &status.spaces[0];
    assert_eq!(space_a.cache_space, hex::encode(a.hash));
    assert_eq!(space_a.space_id.as_deref(), Some(a.space_id.as_str()));
    assert_eq!((space_a.entries, space_a.bytes), (1, 8));
    let mut three = EmbeddingCounters::default();
    for _ in 0..3 {
        three = EmbeddingCounters {
            requests: three.requests + 1,
            inputs: three.inputs + 10,
            hits: three.hits + 6,
            shared: three.shared + 1,
            duplicates: three.duplicates + 2,
            misses: three.misses + 1,
            saved_bytes: three.saved_bytes + 900,
            saved_tokens: three.saved_tokens + 90,
            upstream_bytes: three.upstream_bytes + 100,
            upstream_tokens: three.upstream_tokens + 10,
        };
    }
    assert_eq!(space_a.totals, three);
    assert_eq!(space_a.instance.requests, 2, "this replica's own requests");
    assert_eq!(status.spaces[1].totals, request);
    assert_eq!(status.spaces[1].instance, EmbeddingCounters::default());
}

async fn concurrent_writers_of_the_same_inputs_both_succeed(backend: Backend) {
    let f = Fixture::new(backend).await;
    let caches: Vec<Arc<EmbeddingCache>> =
        (0..2).map(|_| Arc::new(cache(&f, settings()))).collect();
    let s = space(1, 2);
    let mut tasks = Vec::new();
    for (writer, cache) in caches.iter().enumerate() {
        let (cache, s) = (cache.clone(), s.clone());
        tasks.push(tokio::spawn(async move {
            let value = [writer as f32, 1.0];
            // Overlapping keys in opposite order on each writer.
            let mut tags: Vec<u8> = (1..=40).collect();
            if writer == 1 {
                tags.reverse();
            }
            let entries: Vec<_> = tags.iter().map(|tag| entry(*tag, &value)).collect();
            cache.store(&s, Document, &entries).await
        }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(count(&f).await, 40);
    let read = caches[0]
        .lookup(&s, Document, &(1..=40).map(input).collect::<Vec<_>>())
        .await
        .unwrap();
    assert!(read.iter().all(Option::is_some));
}
