set -eu
mkdir -p build
g++ -std=c++20 -O2 -I src -DUSE_ASM -DENABLE_X86_SHANI -c src/crypto/sha256.cpp -o build/sha256.o
g++ -std=c++20 -O2 -I src -DENABLE_X86_SHANI -msha -msse4.1 -mssse3 -c src/crypto/sha256_x86_shani.cpp -o build/sha256_x86_shani.o
g++ -std=c++20 -O2 -I src -c src/crypto/sha256_sse4.cpp -o build/sha256_sse4.o
g++ -std=c++20 -O2 -I src sha_primitive_regression.cpp build/sha256.o build/sha256_x86_shani.o build/sha256_sse4.o -o build/sha_primitive_regression
g++ -std=c++20 -O2 -Wall -Wextra -I src lane_differential.cpp build/sha256.o build/sha256_x86_shani.o build/sha256_sse4.o -o build/lane_differential
./build/sha_primitive_regression
./build/lane_differential
