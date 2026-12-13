// Counts abstract fixed-sum vectors under a coordinatewise max relation.
// No cryptographic operations, real keys, signatures, or adversary workflow.
#include <cstdint>
#include <string>
#include <vector>
#include <iostream>
#include <algorithm>
class n256 {
    uint64_t a[4];
  public:
    n256(uint64_t v=0): a{v,0,0,0}{}
    n256 operator+(const n256& q)const{ n256 o; unsigned __int128 c=0;for(int i=0;i<4;++i){ c=(c>>64)+(unsigned __int128)a[i]+q.a[i];o.a[i]=(uint64_t)c;}return o;}
    n256 operator-(const n256& q)const{ n256 o;uint64_t b=0;for(int i=0;i<4;++i){auto x=(unsigned __int128)q.a[i]+b; o.a[i]=a[i]-(uint64_t)x; b=(a[i]<x);}return o;}
    n256& operator+=(const n256& q){return *this=*this+q;}
    n256& operator-=(const n256& q){return *this=*this-q;}
    std::string dec() const {n256 m=*this;std::string s;while(m.a[0]|m.a[1]|m.a[2]|m.a[3]){unsigned __int128 r=0;for(int i=3;i>=0;--i){r=(r<<64)|m.a[i];m.a[i]=r/10;r%=10;}s+='0'+(unsigned)r;}std::reverse(s.begin(),s.end());return s.empty()?"0":s;}
};
#ifndef TARGETSUM
#define TARGETSUM 97
#endif
#ifndef POSCOUNT
#define POSCOUNT 29
#endif
#ifndef DIGITCAP
#define DIGITCAP 6
#endif
#ifndef GDCAP
#define GDCAP 20
#endif
constexpr int S=TARGETSUM, C=DIGITCAP, D=GDCAP, m=S+1, p=m*m;
using table=std::vector<n256>;
int id(int x,int y,int z){return z*p+x*m+y;}
n256 rect(const table& P,int x0,int x1,int y0,int y1,int z){
  if(x1<0 || y1<0 || x0>x1 || y0>y1) return 0;
  auto r=P[id(x1,y1,z)];
  auto a= x0 ? P[id(x0-1,y1,z)] : n256(0);
  auto b= y0 ? P[id(x1,y0-1,z)] : n256(0);
  auto c= (x0&&y0) ? P[id(x0-1,y0-1,z)] : n256(0);
  return (r-a)-(b-c);
}
int main(){
  table d(m*p), e(m*p), pre(m*p);
  d[0]=1;
  for(int step=1;step<=POSCOUNT;step++){
    int end=std::min(C*(step-1),S), ed=std::min(C*step,S);
    std::fill(pre.begin(),pre.end(),0);
    for(int z=0;z<=end;++z) for(int x=0;x<=end;++x){
      n256 rowsum=0;
      for(int y=0;y<=end;++y){
        rowsum+=d[id(x,y,z)];
        pre[id(x,y,z)]=rowsum+(x?pre[id(x-1,y,z)]:n256(0));
      }
    }
    std::fill(e.begin(),e.end(),0);
    for(int z=0;z<=ed;++z) for(int x=0;x<=ed;++x) for(int y=0;y<=ed;++y){
      auto& v=e[id(x,y,z)];
      const int a=std::max(0,x-C), b=std::max(0,y-C),x1=std::min(x,end),y1=std::min(y,end);
      for(int t=std::max(0,z-end);t<=std::min(C,z);++t){
        if(a>x1 || b>y1)continue;
        v+=rect(pre,a,x1,b,y1,z-t);
        if(t) v-=rect(pre,std::max(a,x-t+1),x1,std::max(b,y-t+1),y1,z-t);
      }
    }
    d.swap(e);
    if(step%5==0) std::cerr<<"counted "<<step<<" edges\n";
  }
  n256 coeff=0;
  for(int t=0;t<=std::min(D,S);++t)for(int x=0;x<=std::min(D,S);++x)for(int y=0;y<=std::min(D,S);++y)
    if(t<=std::max(x,y))coeff+=d[id(S-x,S-y,S-t)];
  std::cout<<coeff.dec()<<"\n";
}
