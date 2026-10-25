//! Бенчмарк X25519 — определяет, насколько важна оптимизация §3.2.
//!
//! Это самый дорогой примитив в протоколе на слабом сервере. Если
//! операция стоит микросекунды, то хендшейк с двумя DH-операциями
//! на сервере съедает заметную часть CPU при большом числе клиентов,
//! и кэширование статического DH (`design` §3.2) даёт реальный выигрыш.
//!
//! Если же операция окажется наносекундной — оптимизация не стоит
//! сложности, и протокол можно упростить до обычного WireGuard.
//!
//! Запускать на целевой платформе.

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use wirelite_crypto::dh::{generate_keypair, public_key, x25519, StaticDhCache};

fn bench_dh(c: &mut Criterion) {
    let (sk_a, _pk_a) = generate_keypair();
    let (_sk_b, pk_b) = generate_keypair();

    let mut group = c.benchmark_group("dh/x25519");
    group.throughput(Throughput::Elements(1));
    group.bench_function("ecdh", |b| b.iter(|| x25519(&sk_a, &pk_b)));
    group.finish();

    // Публичный ключ можно посчитать один раз и кэшировать — именно
    // этим пользуется сервер в `design` §3.2. Здесь он считается
    // заранее, как в реальном коде.
    let mut keygen = c.benchmark_group("dh/public_key");
    keygen.throughput(Throughput::Elements(1));
    keygen.bench_function("from_static_secret", |b| b.iter(|| public_key(&sk_a)));
    keygen.finish();
}

/// Сравнивает форму хендшейка целиком.
///
/// `full_2dh_wireguard` — как в WireGuard: сервер делает две операции.
/// `resume_cached` — предложение WireLite: одна операция на хендшейк.
fn bench_handshake_shape(c: &mut Criterion) {
    let (sk_a, pk_a) = generate_keypair();
    let (sk_b, pk_b) = generate_keypair();

    let mut group = c.benchmark_group("dh/handshake_shape");
    group.throughput(Throughput::Elements(1));

    group.bench_function("full_2dh_wireguard", |b| {
        b.iter(|| {
            let _ = x25519(&sk_a, &pk_b);
            let _ = x25519(&sk_b, &pk_a);
        })
    });

    group.bench_function("resume_1dh_wirelite", |b| {
        b.iter(|| {
            let _ = x25519(&sk_a, &pk_b);
        })
    });

    group.finish();

    // Стоимость построения кэша: платим один раз при добавлении пира.
    let mut cache = c.benchmark_group("dh/cache_build");
    cache.throughput(Throughput::Elements(1));
    cache.bench_function("static_dh_cache_new", |b| {
        b.iter(|| StaticDhCache::new(&sk_a, pk_b))
    });
    cache.finish();

    // Обращение к кэшу в горячем пути: должно быть бесплатно.
    let cached = StaticDhCache::new(&sk_a, pk_b);
    let mut hot = c.benchmark_group("dh/cache_read");
    hot.throughput(Throughput::Elements(1));
    hot.bench_function("cached_secret", |b| b.iter(|| cached.cached()));
    hot.finish();
}

criterion_group!(benches, bench_dh, bench_handshake_shape);
criterion_main!(benches);
