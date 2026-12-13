#pragma once
#include <vector>
#include <string>
#include <stdexcept>
#include <iostream>
namespace harness { inline size_t assertions=0; inline auto& tests(){ static std::vector<std::pair<std::string,void(*)()>> x; return x;} struct Register{ Register(const char* n,void(*fn)()){tests().emplace_back(n,fn);} }; inline void check(bool x,const char* e){ ++assertions;if(!x) throw std::runtime_error(e);} }
#define BOOST_AUTO_TEST_SUITE(n) namespace n {
#define BOOST_AUTO_TEST_SUITE_END() }
#define BOOST_AUTO_TEST_CASE(n) void n(); static harness::Register r_##n{#n,&n}; void n()
#define BOOST_CHECK(x) harness::check(bool(x),#x)
#define BOOST_REQUIRE(x) BOOST_CHECK(x)
#define BOOST_CHECK_EQUAL(x,y) BOOST_CHECK((x)==(y))
#define BOOST_REQUIRE_EQUAL(x,y) BOOST_CHECK_EQUAL(x,y)
