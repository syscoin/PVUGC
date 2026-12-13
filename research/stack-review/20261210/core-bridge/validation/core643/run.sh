set -eu
mkdir -p build
g++ -std=c++20 -O2 -I src -DUSE_ASM -DENABLE_X86_SHANI -c src/crypto/sha256.cpp -o build/sha256.o
g++ -std=c++20 -O2 -I src -DENABLE_X86_SHANI -msha -msse4.1 -mssse3 -c src/crypto/sha256_x86_shani.cpp -o build/sha256_x86_shani.o
g++ -std=c++20 -O2 -I src -c src/crypto/sha256_sse4.cpp -o build/sha256_sse4.o
g++ -std=c++20 -O2 -I src -pthread src/crypto/shrincs_dev.cpp src/llmq/pq_shrincs_warm_cache.cpp src/test/shrincs_warm_cache_tests.cpp test_main.cpp build/sha256.o build/sha256_x86_shani.o build/sha256_sse4.o -o build/warm_cache
./build/warm_cache
