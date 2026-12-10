// Defensive differential test of PR 636's exact RecoverWots against its base.
// Both implementation files are fetched verbatim at the recorded commits.
#include "src/crypto/shrincs_dev.cpp"
#define shrincs_dev baseline_shrincs_dev
#include "base_shrincs_dev.cpp"
#undef shrincs_dev

#include <iostream>
#include <random>
#include <vector>

int main()
{
    std::mt19937_64 rng{0x63620261209ULL};
    std::size_t total{0};
    for (auto backend : {sha256_implementation::STANDARD, sha256_implementation::USE_SSE4_AND_SHANI}) {
        const auto name = SHA256AutoDetect(backend);
        std::size_t cases{0};
        auto check = [&](std::vector<unsigned char> digits) {
            std::array<unsigned char, 64> prefix{};
            for (std::size_t i = 0; i < 16; ++i) prefix[i] = rng();
            CSHA256 seed;
            seed.Write(prefix.data(), prefix.size());
            std::vector<unsigned char> sig(16 * digits.size());
            for (auto& x : sig) x = rng();
            const unsigned char layer = rng();
            const std::uint64_t tree = rng();
            const std::uint32_t key = rng();
            const unsigned char chain_type = (cases & 1) ? 0 : 16;
            const unsigned char public_type = (cases & 1) ? 1 : 17;
            const auto expected = baseline_shrincs_dev::RecoverWots(seed, sig, layer, tree, key, digits, chain_type, public_type);
            const auto actual = shrincs_dev::RecoverWots(seed, sig, layer, tree, key, digits, chain_type, public_type);
            if (actual != expected) {
                std::cerr << "Mismatch: " << name << " case " << cases << " chains " << digits.size() << '\n';
                std::exit(1);
            }
            ++cases;
        };
        // Includes empty, one-chain, all-zero, all-no-work, and every digit
        // at every chain count up to the largest real profile.
        for (std::size_t count = 0; count <= 35; ++count)
            for (unsigned char digit = 0; digit < 16; ++digit)
                check(std::vector<unsigned char>(count, digit));
        // Exhaust the two-chain digit combinations: asymmetric tails and
        // simultaneous finishes, interspersed with no-work chains.
        for (unsigned char a = 0; a < 16; ++a)
            for (unsigned char b = 0; b < 16; ++b) {
                check({a, b});
                check({15, a, 15, b, 15});
            }
        // Exact production chain counts, varied refill and completion orders.
        for (std::size_t count : {32U, 35U}) {
            for (unsigned pivot = 0; pivot < count; ++pivot) {
                std::vector<unsigned char> one_active(count, 15);
                one_active[pivot] = 0;
                check(one_active);
            }
            for (unsigned trial = 0; trial < 2048; ++trial) {
                std::vector<unsigned char> digits(count);
                for (auto& x : digits) x = rng() & 15;
                check(digits);
            }
        }
        std::cout << name << ": " << cases << " differential cases passed; paired="
                  << CSHA256::HasPaddedBlocks2Acceleration() << '\n';
        total += cases;
    }
    std::cout << "Total " << total << " exact-source WOTS recovery comparisons passed\n";
}
