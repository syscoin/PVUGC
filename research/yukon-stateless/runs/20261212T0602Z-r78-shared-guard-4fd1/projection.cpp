// R78: exact conditional q2 direct coverage for root-local prefix/suffix-shared guards.
// No cross-root aliasing, adaptive selection or reconstructed-guard claims.
#include <algorithm>
#include <array>
#include <cassert>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>
using namespace std; using U=__uint128_t;
string dec(U x){if(!x)return "0";string s;while(x){s+=char('0'+x%10);x/=10;}reverse(s.begin(),s.end());return s;}
U countWords(const vector<int>&c,int t){vector<U>a(t+1);a[0]=1;for(int k:c){vector<U>b(t+1);for(int i=0;i<=t;i++)for(int x=0;x<=k&&i+x<=t;x++)b[i+x]+=a[i];a.swap(b);}return a[t];}
// req=1: source B supplies guard. req=3: both sources supply guard.
// In shared suffix coordinates, each required source must choose target route.
U joint(const vector<int>&caps,int t,int mask,int req){int L=t+1,d=int(caps.size())-1;auto id=[=](int a,int b,int c,int m){return (((a*L+b)*L+c)*4+m);};vector<U>cur(L*L*L*4),nxt(cur.size());cur[id(0,0,0,3)]=1;int pre=0,rem=0;for(int c:caps)rem+=c;for(int h=0;h<=d;h++){int cap=caps[h];rem-=cap;fill(nxt.begin(),nxt.end(),0);int lo=max(0,t-rem-cap),hi=min(pre,t);for(int a=lo;a<=hi;a++)for(int b=lo;b<=hi;b++)for(int c=lo;c<=hi;c++)for(int m=0;m<4;m++){U v=cur[id(a,b,c,m)];if(!v)continue;if(h<d&&!m)continue;for(int x=max(0,t-rem-a);x<=cap&&a+x<=t;x++)for(int y=max(0,t-rem-b);y<=cap&&b+y<=t;y++)for(int z=max(0,t-rem-c);z<=cap&&c+z<=t;z++){if(h==d){if(y>=x&&(!(req&2)||z>=x))nxt[id(a+x,b+y,c+z,m)]+=v;continue;}for(int r=0;r<4;r++){if((mask>>h&1)&&(r&req))continue;int next=m&~r;bool cover=(m&r)||((next&1)&&y>=x)||((next&2)&&z>=x);if(cover)nxt[id(a+x,b+y,c+z,next)]+=v;}}}cur.swap(nxt);pre+=cap;}U n=0;for(int m=0;m<4;m++)n+=cur[id(t,t,t,m)];return n;}
U exact(const vector<int>&c,int t,int mask){U a=joint(c,t,mask,1),b=joint(c,t,mask,3);assert(b<=a);return 2*a-b;}
void words(const vector<int>&c,int t,vector<int>&p,vector<vector<int>>&o){if(p.size()==c.size()){if(!t)o.push_back(p);return;}for(int x=0;x<=c[p.size()]&&x<=t;x++){p.push_back(x);words(c,t-x,p,o);p.pop_back();}}
U brute(const vector<int>&c,int t,int mask){vector<vector<int>>B;vector<int>p;words(c,t,p,B);int d=int(c.size())-1,R=1<<d,F=R-1;U n=0;for(auto&a:B)for(auto&b:B)for(auto&z:B)for(int i=0;i<R;i++)for(int j=0;j<R;j++){auto covered=[&](const vector<int>&v,int r){int m=0;for(int h=0;h<d;h++){if(r>>h&1){m|=1<<h;break;}if(v[h]>=a[h])m|=1<<h;}return m;};int suffix=mask;bool guard=(!(i&suffix)&&b[d]>=a[d])||(!(j&suffix)&&z[d]>=a[d]);if(guard&&(covered(b,i)|covered(z,j))==F)n++;}return n;}
int main(){int checks=0;for(int n=2;n<=5;n++)for(int t=0;t<=n;t++)for(int mask=0;mask<(1<<(n-1));mask++){vector<int>c(n,1);assert(exact(c,t,mask)==brute(c,t,mask));checks++;}cout<<"tiny_checks "<<checks<<endl;
vector<int>c={6,7,7,7,7,7,7,8};int t=24,d=7;U N=countWords(c,t),den=N*N*N*(U(1)<<(2*d));array<U,8>best{},worst{};array<int,8>bm{},wm{};for(int mask=0;mask<(1<<d);mask++){int k=__builtin_popcount((unsigned)mask);U n=exact(c,t,mask);if(!best[k]||n<best[k]){best[k]=n;bm[k]=mask;}if(n>worst[k]){worst[k]=n;wm[k]=mask;}cout<<"mask="<<mask<<" k="<<k<<" num="<<dec(n)<<endl;}for(int k=0;k<=d;k++)cout<<"k="<<k<<" best_mask="<<bm[k]<<" best_num="<<dec(best[k])<<" worst_mask="<<wm[k]<<" worst_num="<<dec(worst[k])<<" den="<<dec(den)<<endl;}
