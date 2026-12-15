//! Port of `common/async_utils.py::gather_limited`.
//!
//! Order-preserving bounded concurrency, like Python's
//! `asyncio.gather` with a semaphore: output order matches input order.

use futures::stream::{self, StreamExt};
use std::future::Future;

/// Run `worker` over `items` with at most `limit` futures in flight,
/// returning results in input order.
pub async fn gather_limited<I, F, Fut, R>(items: I, limit: usize, worker: F) -> Vec<R>
where
    I: IntoIterator,
    F: Fn(I::Item) -> Fut,
    Fut: Future<Output = R>,
{
    let limit = limit.max(1);
    stream::iter(items)
        .map(worker)
        .buffered(limit)
        .collect()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn preserves_order_and_bounds_concurrency() {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));

        let in_flight2 = in_flight.clone();
        let max_seen2 = max_seen.clone();
        let results = gather_limited(0..20usize, 4, move |i| {
            let in_flight = in_flight2.clone();
            let max_seen = max_seen2.clone();
            async move {
                let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(now, Ordering::SeqCst);
                tokio::task::yield_now().await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                i * 10
            }
        })
        .await;

        assert_eq!(results, (0..20usize).map(|i| i * 10).collect::<Vec<_>>());
        assert!(max_seen.load(Ordering::SeqCst) <= 4);
    }
}
