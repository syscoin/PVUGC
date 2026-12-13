#include <crypto/sha256.h>
#include <boost/test/unit_test.hpp>
int main(){auto b=SHA256AutoDetect(sha256_implementation::UseImplementation::USE_SSE4_AND_SHANI);std::cout<<"backend="<<b<<"\n";for(const auto& t:harness::tests()){try{t.second();std::cout<<"PASS "<<t.first<<"\n";}catch(const std::exception& e){std::cerr<<"FAIL "<<t.first<<": "<<e.what()<<"\n";return 1;}}std::cout<<"cases="<<harness::tests().size()<<" assertions="<<harness::assertions<<"\n";}
