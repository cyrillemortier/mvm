mod common;
mod v0_baseline;
mod batch;
mod v4_multicore;
mod cryptobench;
mod v1_threads;
mod v2_batch;
mod v3_offload;

fn main() {
    let a = common::parse_args();
    match a.variant.as_str() {
        "v4-multicore" => v4_multicore::run(a),
        "crypto-bench" => cryptobench::run(a),
        "v0-baseline" => v0_baseline::run(a),
        "v1-threads" => v1_threads::run(a),
        "v2-batch" => v2_batch::run(a),
        "v3-offload" => v3_offload::run(a),
        v => common::die(&format!("variante inconnue {v}")),
    }
}
