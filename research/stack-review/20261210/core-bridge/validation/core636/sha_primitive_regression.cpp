// Focused regression harness for syscoin/syscoin PR #636 at c5d311c65c8be21304c98de826121eb80013c746.
// Source files are fetched unchanged from that commit; this is not a daemon/consensus test.
#include <crypto/sha256.h>
#include <crypto/common.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

static uint64_t rng_state = 0x1636c5d311c65c8bULL;
static unsigned char random_byte() {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return static_cast<unsigned char>(rng_state >> 24);
}
template<class C> static void randomize(C& c) { for (auto& b : c) b = random_byte(); }
static void require(bool okay, const char* what) { if (!okay) throw std::runtime_error(what); }

struct PairCase {
    std::vector<unsigned char> prefix;
    std::array<unsigned char,128> blocks{};
    std::array<unsigned char,64> expected{};
};
struct DoubleCase {
    size_t count;
    std::vector<unsigned char> input;
    std::vector<unsigned char> expected;
};
int main() {
    try {
        const auto reference_backend = SHA256AutoDetect(sha256_implementation::STANDARD);
        require(!CSHA256::HasPaddedBlocks2Acceleration(), "scalar dispatch unexpectedly paired");
        std::vector<PairCase> pairs;
        for (size_t c = 0; c < 4096; ++c) {
            PairCase p;
            p.prefix.resize((c % 9) * 64);
            randomize(p.prefix);
            for (size_t lane = 0; lane < 2; ++lane) {
                const size_t len = (c % 5 == 0) ? 38 : ((c + lane * 17) % 56);
                auto* block = p.blocks.data() + lane * 64;
                for (size_t i = 0; i < len; ++i) block[i] = random_byte();
                block[len] = 0x80;
                WriteBE64(block + 56, (p.prefix.size() + len) * 8);
                CSHA256 h;
                if (!p.prefix.empty()) h.Write(p.prefix.data(), p.prefix.size());
                h.Write(block, len).Finalize(p.expected.data() + lane * 32);
            }
            pairs.push_back(std::move(p));
        }
        std::vector<DoubleCase> doubles;
        size_t total_double_hashes = 0;
        for (size_t c = 0; c < 1024; ++c) {
            DoubleCase d;
            d.count = c % 18;
            d.input.resize(std::max<size_t>(1, d.count * 64));
            d.expected.resize(d.count * 32);
            randomize(d.input);
            for (size_t j = 0; j < d.count; ++j) {
                std::array<unsigned char,32> first{};
                CSHA256().Write(d.input.data() + j * 64, 64).Finalize(first.data());
                CSHA256().Write(first.data(), first.size()).Finalize(d.expected.data() + j * 32);
            }
            total_double_hashes += d.count;
            doubles.push_back(std::move(d));
        }
        size_t modes_tested = 0;
        bool executed_paired_hardware = false;
        for (const auto mode : {sha256_implementation::STANDARD, sha256_implementation::USE_SSE4_AND_SHANI}) {
            const auto backend = SHA256AutoDetect(mode);
            const bool accelerated = CSHA256::HasPaddedBlocks2Acceleration();
            executed_paired_hardware |= accelerated;
            for (const auto& p : pairs) {
                CSHA256 h;
                if (!p.prefix.empty()) h.Write(p.prefix.data(), p.prefix.size());
                std::array<unsigned char,66> actual;
                actual.fill(0xa5);
                h.FinalizePaddedBlocks2(actual.data() + 1, p.blocks.data());
                require(actual.front() == 0xa5 && actual.back() == 0xa5, "paired output guard");
                require(std::equal(p.expected.begin(), p.expected.end(), actual.begin() + 1), "paired vs scalar streaming");
                std::array<unsigned char,64> singles{};
                h.FinalizePaddedBlock(singles.data(), p.blocks.data());
                h.FinalizePaddedBlock(singles.data() + 32, p.blocks.data() + 64);
                require(singles == p.expected, "single padded vs scalar streaming / immutable prefix");
            }
            for (const auto& d : doubles) {
                std::vector<unsigned char> actual(d.expected.size() + 2, 0xa5);
                SHA256D64(actual.data() + 1, d.input.data(), d.count);
                require(actual.front() == 0xa5 && actual.back() == 0xa5, "D64 output guard");
                require(std::equal(d.expected.begin(), d.expected.end(), actual.begin() + 1), "D64 vs scalar double hash");
                auto inplace = d.input;
                SHA256D64(inplace.data(), inplace.data(), d.count);
                require(std::equal(d.expected.begin(), d.expected.end(), inplace.begin()), "D64 in-place");
            }
            ++modes_tested;
            std::cout << "{\"backend\":\"" << backend << "\",\"paired_hardware\":" << (accelerated ? "true" : "false")
                      << ",\"pair_cases\":" << pairs.size() << ",\"d64_batches\":" << doubles.size()
                      << ",\"d64_hashes\":" << total_double_hashes << ",\"passed\":true}\n";
        }
        std::cout << "{\"modes_tested\":" << modes_tested << ",\"executed_paired_hardware\":"
                  << (executed_paired_hardware ? "true" : "false") << ",\"passed\":true}\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}

