use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use hopr_types::crypto::{
    keypairs::ChainKeypair,
    prelude::{Hash, Keypair},
    vrf::{derive_vrf_parameters, derive_vrf_parameters_if, derive_vrf_v},
};

// Avoid musl's default allocator due to degraded performance
//
// https://nickb.dev/blog/default-musl-allocator-considered-harmful-to-performance
#[cfg(all(feature = "allocator-mimalloc", feature = "allocator-jemalloc"))]
compile_error!(
    "feature \"allocator-jemalloc\" and feature \"allocator-mimalloc\" cannot be enabled at the same time"
);
#[cfg(all(target_os = "linux", feature = "allocator-mimalloc"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
#[cfg(all(target_os = "linux", feature = "allocator-jemalloc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const SAMPLE_SIZE: usize = 100_000;

pub fn vrf_bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("vrf_bench");
    group.sample_size(SAMPLE_SIZE);
    group.throughput(Throughput::Elements(1));

    group.bench_function("vrf_derive_bench", |b| {
        let ck = ChainKeypair::random();
        let hash = Hash::create(&[b"test"]);
        let dst = Hash::create(&[b"dst"]);
        b.iter(|| {
            derive_vrf_parameters(hash, &ck, dst.as_ref()).unwrap();
        })
    });

    group.bench_function("vrf_v_only_bench", |b| {
        let ck = ChainKeypair::random();
        let hash = Hash::create(&[b"test"]);
        let dst = Hash::create(&[b"dst"]);
        b.iter(|| {
            derive_vrf_v(hash, &ck, dst.as_ref()).unwrap();
        })
    });

    // A winning ticket, decided and proven in two separate derivations (V computed twice)
    group.bench_function("vrf_win_two_derivations_bench", |b| {
        let ck = ChainKeypair::random();
        let hash = Hash::create(&[b"test"]);
        let dst = Hash::create(&[b"dst"]);
        b.iter(|| {
            derive_vrf_v(hash, &ck, dst.as_ref()).unwrap();
            derive_vrf_parameters(hash, &ck, dst.as_ref()).unwrap();
        })
    });

    // A winning ticket, decided and proven in one derivation (V computed once)
    group.bench_function("vrf_win_single_derivation_bench", |b| {
        let ck = ChainKeypair::random();
        let hash = Hash::create(&[b"test"]);
        let dst = Hash::create(&[b"dst"]);
        b.iter(|| {
            derive_vrf_parameters_if(hash, &ck, dst.as_ref(), |_| true).unwrap();
        })
    });
}

criterion_group!(benches, vrf_bench);
criterion_main!(benches);
