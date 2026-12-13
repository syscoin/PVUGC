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
U joint(const vector<int>&caps,int t,int k,int req,bool prefix){int L=t+1,d=int(caps.size())-1;auto id=[=](int a,int b,int c,int m){return (((a*L+b)*L+c)*4+m);};vector<U>cur(L*L*L*4),nxt(cur.size());cur[id(0,0,0,3)]=1;int pre=0,rem=0;for(int c:caps)rem+=c;for(int h=0;h<=d;h++){int cap=caps[h];rem-=cap;fill(nxt.begin(),nxt.end(),0);int lo=max(0,t-rem-cap),hi=min(pre,t);for(int a=lo;a<=hi;a++)for(int b=lo;b<=hi;b++)for(int c=lo;c<=hi;c++)for(int m=0;m<4;m++){U v=cur[id(a,b,c,m)];if(!v)continue;if(h<d&&!m)continue;for(int x=max(0,t-rem-a);x<=cap&&a+x<=t;x++)for(int y=max(0,t-rem-b);y<=cap&&b+y<=t;y++)for(int z=max(0,t-rem-c);z<=cap&&c+z<=t;z++){if(h==d){if(y>=x&&(!(req&2)||z>=x))nxt[id(a+x,b+y,c+z,m)]+=v;continue;}for(int r=0;r<4;r++){if((prefix?h<k:h>=d-k)&&(r&req))continue;int next=m&~r;bool cover=(m&r)||((next&1)&&y>=x)||((next&2)&&z>=x);if(cover)nxt[id(a+x,b+y,c+z,next)]+=v;}}}cur.swap(nxt);pre+=cap;}U n=0;for(int m=0;m<4;m++)n+=cur[id(t,t,t,m)];return n;}
U exact(const vector<int>&c,int t,int k,bool prefix){U a=joint(c,t,k,1,prefix),b=joint(c,t,k,3,prefix);assert(b<=a);return 2*a-b;}
void words(const vector<int>&c,int t,vector<int>&p,vector<vector<int>>&o){if(p.size()==c.size()){if(!t)o.push_back(p);return;}for(int x=0;x<=c[p.size()]&&x<=t;x++){p.push_back(x);words(c,t-x,p,o);p.pop_back();}}
U brute(const vector<int>&c,int t,int k,bool prefix){vector<vector<int>>B;vector<int>p;words(c,t,p,B);int d=int(c.size())-1,R=1<<d,F=R-1;U n=0;for(auto&a:B)for(auto&b:B)for(auto&z:B)for(int i=0;i<R;i++)for(int j=0;j<R;j++){auto mask=[&](const vector<int>&v,int r){int m=0;for(int h=0;h<d;h++){if(r>>h&1){m|=1<<h;break;}if(v[h]>=a[h])m|=1<<h;}return m;};int suffix=prefix?(1<<k)-1:F^((1<<(d-k))-1);bool guard=(!(i&suffix)&&b[d]>=a[d])||(!(j&suffix)&&z[d]>=a[d]);if(guard&&(mask(b,i)|mask(z,j))==F)n++;}return n;}
int main(){int checks=0;for(int n=2;n<=5;n++)for(int t=0;t<=n;t++)for(int k=0;k<n;k++){vector<int>c(n,1);for(bool prefix:{false,true}){assert(exact(c,t,k,prefix)==brute(c,t,k,prefix));checks++;}}for(int t=0;t<=5;t++)for(int k=0;k<=2;k++){vector<int>c={2,2,1};for(bool prefix:{false,true}){assert(exact(c,t,k,prefix)==brute(c,t,k,prefix));checks++;}}cout<<"tiny_checks "<<checks<<endl;
int r,t;while(cin>>r>>t){vector<int>c(3*r-1);for(int&x:c)cin>>x;int d=int(c.size())-1;U N=countWords(c,t),den=N*N*N*(U(1)<<(2*d));for(bool prefix:{false,true}){U prev=0;for(int k=d;k>=0;k--){U n=exact(c,t,k,prefix);assert(!prev||n>=prev);prev=n;long double old=r==3?17811985689635330945966.L/1195092568622310912000000000.L:88603232405165115874477697678.L/1268241794562545318301696000000000000.L;long long cost=512LL*((1LL<<d)+c.back()*(1LL<<k));cout<<"prefix="<<prefix<<" r="<<r<<" t="<<t<<" k="<<k<<" N="<<dec(N)<<" num="<<dec(n)<<" den="<<dec(den)<<" ratio="<<setprecision(15)<<(long double)n/(long double)den/old<<" guard_min="<<cost<<endl;}}}}
