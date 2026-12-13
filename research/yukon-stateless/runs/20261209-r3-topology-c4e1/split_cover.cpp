// Exact bounded integer DP for same-route max coverage in two fixed-sum groups.
// Every coefficient is <= (7^26)^3 or (7^3*21)^3 < 2^256.
#include <boost/multiprecision/cpp_int.hpp>
#include <algorithm>
#include <iostream>
#include <vector>
using N=boost::multiprecision::uint256_t;
using namespace std;
void count(vector<int> caps,int S,char group){
 int m=S+1,p=m*m; auto id=[&](int x,int y,int z){return z*p+x*m+y;};
 vector<N>d(m*p),e(m*p),pre(m*p);d[0]=1;int end=0;
 auto rect=[&](int a,int b,int c,int f,int z)->N{if(a>b||c>f)return 0;N v=pre[id(b,f,z)];if(a)v-=pre[id(a-1,f,z)];if(c){v-=pre[id(b,c-1,z)];if(a)v+=pre[id(a-1,c-1,z)];}return v;};
 for(int cap:caps){int ed=min(S,end+cap);fill(pre.begin(),pre.end(),0);
  for(int z=0;z<=end;++z)for(int x=0;x<=end;++x){N acc=0;for(int y=0;y<=end;++y){acc+=d[id(x,y,z)];pre[id(x,y,z)]=acc+(x?pre[id(x-1,y,z)]:N(0));}}
  fill(e.begin(),e.end(),0);
  for(int z=0;z<=ed;++z)for(int x=0;x<=ed;++x)for(int y=0;y<=ed;++y){int a=max(0,x-cap),c=max(0,y-cap),b=min(x,end),f=min(y,end);if(a>b||c>f)continue;N v=0;
   for(int t=max(0,z-end);t<=min(cap,z);++t){v+=rect(a,b,c,f,z-t);if(t)v-=rect(max(a,x-t+1),b,max(c,y-t+1),f,z-t);}e[id(x,y,z)]=v;
  }d.swap(e);end=ed;
 }
 for(int s=0;s<=S;++s)cout<<group<<" "<<s<<" "<<d[id(s,s,s)]<<"\n";
}
int main(){count(vector<int>(26,6),97,'A');count({6,6,6,20},38,'B');count({2,2,2},6,'T');}
