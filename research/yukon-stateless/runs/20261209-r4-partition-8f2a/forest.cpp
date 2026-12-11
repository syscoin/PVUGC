// Exact coefficient counts for two-disclosure coverage conditional on full route equality.
// A forest lane is a binary tree of h edges, cap c per edge, positive guard 1..g.
// All h+1 digits have fixed sum s. No cryptographic implementation.
#include <boost/multiprecision/cpp_int.hpp>
#include <algorithm>
#include <iostream>
#include <vector>
#include <cstdlib>
using Z=boost::multiprecision::uint256_t;
int main(int argc,char**argv){
 if(argc!=4)return 2;
 int h=atoi(argv[1]),c=atoi(argv[2]),g=atoi(argv[3]);
 int S=(h*c+g+1)/2,m=S+1,p=m*m;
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
 for(int s=1;s<=S;s++){
  Z N=0,K=0;for(int t=1;t<=std::min(g,s);t++){
   N+=w[s-t];for(int a=1;a<=std::min(g,s);a++)for(int b=1;b<=std::min(g,s);b++)if(t<=std::max(a,b))K+=d[ix(s-a,s-b,s-t)];
  }
  if(N!=0)std::cout<<h<<' '<<c<<' '<<g<<' '<<s<<' '<<N<<' '<<K<<'\n';
 }
}
