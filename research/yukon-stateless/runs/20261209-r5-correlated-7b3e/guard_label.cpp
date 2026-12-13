// Exact per-guard-value tables of depth words and covered triples.
// Fixed-sum h edge digits in [0,c] plus one guard in [1,g].
// Coefficient recurrence adapted from r4 forest.cpp (non-cryptographic model).
#include <boost/multiprecision/cpp_int.hpp>
#include <algorithm>
#include <iostream>
#include <vector>
#include <cstdlib>
using Z=boost::multiprecision::uint256_t;
int main(int argc,char**argv){
 if(argc!=5)return 2;
 int h=atoi(argv[1]),c=atoi(argv[2]),g=atoi(argv[3]),S=atoi(argv[4]);
 int m=S+1,p=m*m;
 auto ix=[=](int x,int y,int z){return z*p+x*m+y;};
 std::vector<Z>d(m*p),e(m*p),pre(m*p);d[0]=1;
 auto rect=[&](int a,int b,int u,int v,int z)->Z{
  if(a>b||u>v)return 0;
  Z x=pre[ix(b,v,z)];if(a)x-=pre[ix(a-1,v,z)];if(u)x-=pre[ix(b,u-1,z)];if(a&&u)x+=pre[ix(a-1,u-1,z)];return x;
 };
 for(int j=1;j<=h;j++){
  int old=std::min(S,c*(j-1)),end=std::min(S,c*j);
  for(int z=0;z<=old;z++)for(int x=0;x<=old;x++){
   Z row=0;for(int y=0;y<=old;y++){row+=d[ix(x,y,z)];pre[ix(x,y,z)]=row+(x?pre[ix(x-1,y,z)]:Z(0));}
  }
  std::fill(e.begin(),e.end(),0);
  for(int z=0;z<=end;z++)for(int x=0;x<=end;x++)for(int y=0;y<=end;y++){
   int a=std::max(0,x-c),b=std::min(x,old),u=std::max(0,y-c),v=std::min(y,old);
   if(a>b||u>v)continue;
   Z q=0;for(int t=std::max(0,z-old);t<=std::min(c,z);t++){
    q+=rect(a,b,u,v,z-t);
    if(t)q-=rect(std::max(a,x-t+1),b,std::max(u,y-t+1),v,z-t);
   }e[ix(x,y,z)]=q;
  }d.swap(e);
 }
 std::vector<Z>w(S+1);w[0]=1;
 for(int j=0;j<h;j++){std::vector<Z>v(S+1);for(int s=0;s<=S;s++)for(int i=0;i<=std::min(c,s);i++)v[s]+=w[s-i];w.swap(v);}
 for(int t=1;t<=std::min(g,S);t++)std::cout<<"N "<<t<<' '<<w[S-t]<<'\n';
 for(int a=1;a<=std::min(g,S);a++)for(int b=1;b<=std::min(g,S);b++)for(int t=1;t<=std::min(g,S);t++){
  Z K=t<=std::max(a,b)?d[ix(S-a,S-b,S-t)]:Z(0);
  if(K!=0)std::cout<<"K "<<a<<' '<<b<<' '<<t<<' '<<K<<'\n';
 }
}
