//! Бенчмарк AEAD: ChaCha20-Poly1305 против AES-256-GCM.
//!
//! Цель — ответить на вопрос из `docs/DESIGN.md` §4: какой примитив
//! выгоднее на слабом сервере. Запускать нужно **на целевой платформе**:
//! цифры с x86 с AES-NI ничего не говорят про ARMv7 без крипто-расширений.
//!
//! Запуск:
//! ```sh
//! cargo bench --bench bench_aead
//! cargo bench --bench bench_aead -- --save-baseline weak-server
//! ```

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use wirelite_crypto::aead::{Aead, Aes256Gcm, ChaCha20Poly1305, Key, KeyInit, Nonce};
use wirelite_crypto::{KEY_LEN, NONCE_LEN};

/// Размеры, репрезентативные для реального трафика VPN.
///
/// 128 — типичный пакет с ACK/keepalive в малой полосе.
/// 1280 — видео/WebRTC после фрагментации.
/// 1440 — верхняя граница padding-класса.
const SIZES: [usize; 6] = [64, 128, 256, 512, 1280, 1440];

/// Сколько пакетов обрабатываем за одну итерацию бенчмарка.
///
/// Criterion по умолчанию мерит одну операцию и сам масштабирует
/// итерации. Для AEAD этого мало: накладные расходы таймера
/// сопоставимы с ценой одного пакета. Фиксированный пакетный размер
/// даёт стабильные цифры.
const PACKETS_PER_ITER: usize = 64;

fn bench_encrypt(c: &mut Criterion) {
    let key = Key::from_bytes(&[0x11; KEY_LEN]);
    let nonce = Nonce::from_bytes(&[0x22; NONCE_LEN]);

    let mut group = c.benchmark_group("aead/encrypt");

    for size in SIZES {
        let plain = vec![0x5Au8; size];

        // Пропускная способность обязана выставляться **внутри** цикла,
        // для каждого размера своего. Раньше она задавалась один раз
        // для всей группы с жёстко зашитыми 128 байтами, а `SIZES`
        // перебирал шесть размеров. Итог: у пяти из шести строк отчёта
        // «МБ/с» считался от неверного числа байт, и цифры для 64, 256,
        // 512, 1280 и 1440 байт были просто неверными.
        group.throughput(Throughput::Bytes((size * PACKETS_PER_ITER) as u64));

        group.bench_with_input(
            BenchmarkId::new("chacha20poly1305", size),
            &plain,
            |b, p| {
                let aead = ChaCha20Poly1305::new(&key);
                // Буфер переиспользуется: копирование не должно попадать
                // в измерение, мы меряем сам AEAD.
                let mut buf = p.to_vec();
                b.iter(|| {
                    for _ in 0..PACKETS_PER_ITER {
                        buf.clear();
                        buf.extend_from_slice(p);
                        aead.encrypt_in_place(&nonce, &[], &mut buf);
                        std::hint::black_box(&buf);
                    }
                });
            },
        );

        group.bench_with_input(BenchmarkId::new("aes256gcm", size), &plain, |b, p| {
            let aead = Aes256Gcm::new(&key);
            let mut buf = p.to_vec();
            b.iter(|| {
                for _ in 0..PACKETS_PER_ITER {
                    buf.clear();
                    buf.extend_from_slice(p);
                    aead.encrypt_in_place(&nonce, &[], &mut buf);
                    std::hint::black_box(&buf);
                }
            });
        });
    }
    group.finish();
}

fn bench_decrypt(c: &mut Criterion) {
    let key = Key::from_bytes(&[0x11; KEY_LEN]);
    let nonce = Nonce::from_bytes(&[0x22; NONCE_LEN]);

    let mut group = c.benchmark_group("aead/decrypt");

    for size in [128usize, 1280] {
        let cipher = {
            let aead = ChaCha20Poly1305::new(&key);
            let mut buf = vec![0x5Au8; size];
            aead.encrypt_in_place(&nonce, &[], &mut buf);
            buf
        };

        group.throughput(Throughput::Bytes((size * PACKETS_PER_ITER) as u64));
        group.bench_with_input(
            BenchmarkId::new("chacha20poly1305", size),
            &cipher,
            |b, ct| {
                let aead = ChaCha20Poly1305::new(&key);
                let mut buf = ct.clone();
                b.iter(|| {
                    for _ in 0..PACKETS_PER_ITER {
                        buf.clear();
                        buf.extend_from_slice(ct);
                        aead.decrypt_in_place(&nonce, &[], &mut buf).unwrap();
                        std::hint::black_box(&buf);
                    }
                });
            },
        );
    }
    group.finish();
}

/// Сколько стоит наша абстракция поверх библиотеки.
///
/// Если обёртка заметно медленнее прямого вызова — виновата абстракция,
/// а не примитив, и это надо чинить до того, как мерить что-то дальше.
fn bench_overhead(c: &mut Criterion) {
    use chacha20poly1305::aead::{AeadInPlace as _, KeyInit as _};

    let key_bytes = [0x11u8; KEY_LEN];
    let nonce_bytes = [0x22u8; NONCE_LEN];
    let size = 128usize;

    let mut group = c.benchmark_group("aead/overhead");
    group.throughput(Throughput::Bytes((size * PACKETS_PER_ITER) as u64));

    group.bench_function("wirelite_wrapper", |b| {
        let key = Key::from_bytes(&key_bytes);
        let nonce = Nonce::from_bytes(&nonce_bytes);
        let aead = ChaCha20Poly1305::new(&key);
        let mut buf = vec![0u8; size];
        b.iter(|| {
            for _ in 0..PACKETS_PER_ITER {
                buf.clear();
                buf.resize(size, 0);
                aead.encrypt_in_place(&nonce, &[], &mut buf);
            }
        });
    });

    group.bench_function("library_direct", |b| {
        let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key_bytes).unwrap();
        let n = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
        let mut buf = vec![0u8; size];
        b.iter(|| {
            for _ in 0..PACKETS_PER_ITER {
                buf.clear();
                buf.resize(size, 0);
                let tag = c
                    .encrypt_in_place_detached(n, &[], &mut buf)
                    .unwrap();
                buf.extend_from_slice(&tag);
            }
        });
    });
    group.finish();
}

/// Сколько стоит `default_aead` — выбор примитива по железу.
///
/// Этот вызов делается один раз при старте, но если он дорогой,
/// то на слабом сервере с сотней сессий старт заметно замедлится.
fn bench_hw_detection(c: &mut Criterion) {
    let mut group = c.benchmark_group("aead/hw_detect");
    group.bench_function("default_aead", |b| {
        b.iter(wirelite_crypto::aead::default_aead)
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_encrypt,
    bench_decrypt,
    bench_overhead,
    bench_hw_detection
);
criterion_main!(benches);