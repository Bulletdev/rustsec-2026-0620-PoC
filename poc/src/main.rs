//! RUSTSEC-2026-0620 PoC - negate_lazy underflow verification
//!
//! Runs the official regression test vectors from issue #934 against
//! vartime_multiscalar_mul. On CPUs with AVX-512 (compiled with nightly),
//! the buggy backend produces an INCORRECT result.
//!
//! Usage:
//!   # Stable toolchain (serial/simd backend) - should PASS
//!   cargo run --release
//!
//!   # Nightly toolchain (AVX-512 auto-detect on 4.0.0-4.1.3) - will FAIL on AVX-512 CPUs
//!   cargo +nightly run --release
//!
//! For authorized security testing only.

use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use hex_literal::hex;

fn main() {
    println!("RUSTSEC-2026-0620 PoC - negate_lazy underflow verification");
    println!("curve25519-dalek 4.1.3 (auto-detect range)");
    println!();

    print_cpu_info();

    let p0_bytes = hex!("9fcf3efa6d9a76544361721c251451d40f9b8ddfb6e5fa7f2f259511cb593cdf");
    let p1_bytes = hex!("bf3f1a1b1eeffe7b314612bc48d227fe6b4af13d7ee2e4abe3466ecda70ba0d0");
    let p2_bytes = hex!("35d9a062e4f3baf9f2c050e43bd9acf67781133c5ce256e7f5abdc29419164de");

    let p0 = CompressedEdwardsY(p0_bytes).decompress().expect("P0 decompress failed");
    let p1 = CompressedEdwardsY(p1_bytes).decompress().expect("P1 decompress failed");
    let p2 = CompressedEdwardsY(p2_bytes).decompress().expect("P2 decompress failed");

    let expected = CompressedEdwardsY(hex!(
        "3467c6aa0cee2f61068fdcbd788b52ca056af230f04c5c3ba057f2eaaeb96b97"
    ));

    println!("[*] Test vectors (issue #934):");
    println!("    P0 = {}", encode(&p0_bytes));
    println!("    P1 = {}", encode(&p1_bytes));
    println!("    P2 = {}", encode(&p2_bytes));
    println!("    Expected R = {}", encode(&expected.0));
    println!();

    // Test 1: direct addition (no scalar mul, no negate_lazy)
    let sum = p0 + p1 + p2;
    let sum_compressed = sum.compress();
    let sum_ok = sum_compressed == expected;
    println!("[1] Direct addition (P0 + P1 + P2):");
    println!("    Result   = {}", encode(&sum_compressed.0));
    println!("    Expected = {}", encode(&expected.0));
    println!("    Status   = {}", if sum_ok { "PASS" } else { "FAIL (bug in addition path)" });
    println!();

    // Test 2: vartime_multiscalar_mul (triggers negate_lazy in AVX-512 backend)
    let scalars = [Scalar::ONE, Scalar::ONE, Scalar::ONE];
    let points = [p0, p1, p2];
    let msm_result = curve25519_dalek::EdwardsPoint::vartime_multiscalar_mul(&scalars, &points);
    let msm_compressed = msm_result.compress();
    let msm_ok = msm_compressed == expected;
    println!("[2] vartime_multiscalar_mul([1,1,1], [P0,P1,P2]):");
    println!("    Result   = {}", encode(&msm_compressed.0));
    println!("    Expected = {}", encode(&expected.0));
    println!("    Status   = {}", if msm_ok { "PASS" } else { "FAIL - VULNERABILITY CONFIRMED" });
    println!();

    // Test 3: signature verification simulation
    // ed25519 verify does: s*B + k*A via vartime_multiscalar_mul
    // wrong result = valid signature rejected
    let s1 = Scalar::from(42u64);
    let s2 = Scalar::from(17u64);
    let reference = p0 * s1 + p1 * s2;
    let msm_ref = curve25519_dalek::EdwardsPoint::vartime_multiscalar_mul(&[s1, s2], &[p0, p1]);
    let sig_ok = reference.compress() == msm_ref.compress();
    println!("[3] Signature verification simulation (s1*P0 + s2*P1):");
    println!("    scalar_mul result = {}", encode(&reference.compress().0));
    println!("    msm result       = {}", encode(&msm_ref.compress().0));
    println!("    Match            = {}", if sig_ok { "PASS" } else { "FAIL - VALID SIGNATURE WOULD BE REJECTED" });
    println!();

    println!("==============================================================");
    if !msm_ok || !sig_ok {
        println!("VULNERABLE: AVX-512 backend active, producing wrong results.");
        println!("Impact: ed25519 verify, bulletproofs, schnorrkel will reject");
        println!("        valid inputs or accept invalid ones.");
        std::process::exit(1);
    } else {
        println!("NOT VULNERABLE: backend producing correct results.");
        println!("AVX-512 is not active, or the fix (>= 5.1.0) is applied.");
        std::process::exit(0);
    }
}

fn print_cpu_info() {
    println!("[*] CPU features:");
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512ifma") {
            println!("    avx512ifma: DETECTED");
        } else {
            println!("    avx512ifma: not detected");
        }
        if std::arch::is_x86_feature_detected!("avx512vl") {
            println!("    avx512vl:   DETECTED");
        } else {
            println!("    avx512vl:   not detected");
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    println!("    not x86_64 - AVX-512 not applicable");
    println!();
}

fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}
