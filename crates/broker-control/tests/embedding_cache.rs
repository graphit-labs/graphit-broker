//! The embedding cache on every backend: hits in key order, first writes kept.
use broker_control::{
    EmbeddingCacheEntry, EmbeddingCacheKey, EmbeddingCacheLimits, EmbeddingCacheProvenance,
};
use broker_test_support::{backend::Backend, backend_test, control::Fixture};
use std::num::NonZeroUsize;

backend_test!(entries_are_read_in_order_and_never_overwritten);

fn limits() -> EmbeddingCacheLimits {
    let n = |v| NonZeroUsize::new(v).unwrap();
    EmbeddingCacheLimits {
        dimensions: n(3),
        max_entries: n(4),
        vector_json_bytes: n(256),
        metadata_bytes: n(128),
    }
}
fn key(input: u8) -> EmbeddingCacheKey {
    EmbeddingCacheKey::new([7; 32], [input; 32])
}
const PROVENANCE: EmbeddingCacheProvenance<'static> = EmbeddingCacheProvenance {
    provider: "openai-compatible",
    revision: "r1",
    model: "embed",
    input_type: "document",
};
fn entry(input: u8, vector: &[f32]) -> EmbeddingCacheEntry<'_> {
    EmbeddingCacheEntry {
        key: key(input),
        provenance: PROVENANCE,
        vector,
    }
}

async fn entries_are_read_in_order_and_never_overwritten(backend: Backend) {
    let f = Fixture::new(backend).await;
    let cache = &f.control;
    let (one, two, three) = ([1.0, 2.0, 3.0], [4.0, 5.5, -6.0], [0.0, 0.0, 1.0]);
    assert_eq!(
        cache
            .read_embeddings(limits(), &[key(1), key(2)])
            .await
            .unwrap(),
        [None, None]
    );
    let write = cache
        .insert_embeddings(limits(), &[entry(1, &one)])
        .await
        .unwrap();
    assert_eq!((write.inserted, write.unchanged), (1, 0));
    let write = cache
        .insert_embeddings(limits(), &[entry(1, &three), entry(2, &two)])
        .await
        .unwrap();
    assert_eq!((write.inserted, write.unchanged), (1, 1));
    assert_eq!(
        cache
            .read_embeddings(limits(), &[key(2), key(1), key(3)])
            .await
            .unwrap(),
        [Some(two.to_vec()), Some(one.to_vec()), None]
    );
    for vector in [&[1.0, f32::NAN, 0.0][..], &[1.0, 2.0][..]] {
        let error = cache
            .insert_embeddings(limits(), &[entry(4, vector)])
            .await
            .unwrap_err();
        assert_eq!(error.code, "invalid_embedding");
    }
    let too_many: Vec<_> = (0..5).map(key).collect();
    assert_eq!(
        cache
            .read_embeddings(limits(), &too_many)
            .await
            .unwrap_err()
            .code,
        "invalid_embedding"
    );
    // A corrupt stored vector is an error, never a miss.
    f.exec("UPDATE embedding_cache SET embedding_json='[1,2]'", &[])
        .await;
    assert_eq!(
        cache
            .read_embeddings(limits(), &[key(1)])
            .await
            .unwrap_err()
            .code,
        "corrupt_row"
    );
}
