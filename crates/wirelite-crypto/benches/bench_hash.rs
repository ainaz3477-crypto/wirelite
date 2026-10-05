//! Бенчмарк хэша и KDF.
//!
//! BLAKE2s vs keyed-BLAKE2s, плюс стоимость HKDF в разных
//! конфигурациях вывода ключей. Вывод ключей происходит один раз
//! на хендшейк, поэтому это менее критично, чем AEAD и DH, но
//! на 32-битном ARM разница между HMAC-SHA256 и BLAKE2s заметна.

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use wirelite_crypto::hash::{blake2s, derive_direction_keys, derive_rekey, hkdf_blake2s};

fn bench_hash(c: &mut Criterion) {
    let mut group = c.benchmark_group("hash/blake2s");

    // Хэш короткого входа — типичный сценарий cookie/MAC.
    let short = [0u8; 32];
    group.throughput(Throughput::Bytes(short.len() as u64));
    group.bench_function("unkeyed_32b", |b| b.iter(|| blake2s(b"", &short)));
    group.bench_function("keyed_32b", |b| b.iter(|| blake2s(b"key-material", &short)));

    // Хэш блока — сценарий вывода ключей из DH (32 байта) или
    // из цепочки rekey.
    group.finish();

    let mut long = c.benchmark_group("hash/blake2s_long");
    let data = [0x7Fu8; 128];
    long.throughput(Throughput::Bytes(data.len() as u64));
    long.bench_function("unkeyed_128b", |b| b.iter(|| blake2s(b"", &data)));
    long.bench_function("keyed_128b", |b| b.iter(|| blake2s(b"key-material", &data)));
    long.finish();
}

fn bench_kdf(c: &mut Criterion) {
    let ikm = [0x42u8; 32];
    let salt = [0x13u8; 32];

    let mut group = c.benchmark_group("kdf/hkdf_blake2s");
    group.throughput(Throughput::Elements(1));

    // Один блок — самый частый случай: вывод sending_key.
    let mut one = [0u8; 32];
    group.bench_function("expand_32b", |b| {
        b.iter(|| hkdf_blake2s(&salt, &ikm, b"wirelite-send-v1", &mut one))
    });

    // Два блока — вывод пары направлений, design §3.3.
    let mut pair = [0u8; 64];
    group.bench_function("expand_64b", |b| {
        b.iter(|| hkdf_blake2s(&salt, &ikm, b"wirelite-send-v1", &mut pair))
    });

    group.finish();

    let mut group = c.benchmark_group("kdf/keys");
    group.throughput(Throughput::Elements(1));

    group.bench_function("derive_direction_keys", |b| {
        b.iter(|| derive_direction_keys(&ikm, &salt))
    });

    // Rekey без DH — ключевая оптимизация design §3.3.
    group.bench_function("derive_rekey", |b| {
        b.iter(|| derive_rekey(&ikm, 7))
    });

    group.finish();
}

criterion_group!(benches, bench_hash, bench_kdf);
criterion_main!(benches);