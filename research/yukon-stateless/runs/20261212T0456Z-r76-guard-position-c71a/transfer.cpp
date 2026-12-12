#include <algorithm>
#include <array>
#include <cassert>
#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <map>
using namespace std;using U=__uint128_t;using M=array<array<U,4>,4>;
string dec(U x){if(!x)return "0";string s;while(x){s+=char('0'+x%10);x/=10;}reverse(s.begin(),s.end());return s;}
U sumrow(array<U,4> a){U s=0;for(U x:a)s+=x;return s;}
U powu(U a,int n){U z=1;while(n--)z*=a;return z;}
array<int,4> tr(int live,int a,int b,int c){array<int,4> z{};for(int r=0;r<4;r++){int next=live&~r;bool cover=(live&r)||((next&1)&&b>=a)||((next&2)&&c>=a);if(cover)z[next]++;}return z;}
U countWords(vector<int> caps,int t){vector<U>a(t+1);a[0]=1;for(int k:caps){vector<U>b(t+1);for(int i=0;i<=t;i++)for(int x=0;x<=k&&i+x<=t;x++)b[i+x]+=a[i];a.swap(b);}return a[t];}
// R75 recurrence, retaining terminal mask and allowing arbitrary initial mask.
array<U,4> dp(vector<int> caps,int t,int start){int L=t+1;auto id=[=](int a,int b,int c,int m){return (((a*L+b)*L+c)*4+m);};vector<U>cur(L*L*L*4),nxt(cur.size());cur[id(0,0,0,start)]=1;int pre=0,rem=0;for(int c:caps)rem+=c;
for(int cap:caps){rem-=cap;fill(nxt.begin(),nxt.end(),0);int lo=max(0,t-rem-cap),hi=min(pre,t);for(int a=lo;a<=hi;a++)for(int b=lo;b<=hi;b++)for(int c=lo;c<=hi;c++)for(int m=1;m<4;m++){U v=cur[id(a,b,c,m)];if(!v)continue;for(int x=max(0,t-rem-a);x<=cap&&a+x<=t;x++)for(int y=max(0,t-rem-b);y<=cap&&b+y<=t;y++)for(int z=max(0,t-rem-c);z<=cap&&c+z<=t;z++){auto w=tr(m,x,y,z);for(int q=0;q<4;q++)if(w[q])nxt[id(a+x,b+y,c+z,q)]+=v*w[q];}}cur.swap(nxt);pre+=cap;}
array<U,4> n{};for(int m=0;m<4;m++)n[m]=cur[id(t,t,t,m)];return n;}
void words(const vector<int>&caps,int t,vector<int>&p,vector<vector<int>>&out){if(p.size()==caps.size()){if(t==0)out.push_back(p);return;}for(int x=0;x<=caps[p.size()]&&x<=t;x++){p.push_back(x);words(caps,t-x,p,out);p.pop_back();}}
array<U,4> brute(vector<int>caps,int t,int start){vector<vector<int>>B;vector<int>p;words(caps,t,p,B);int R=1<<caps.size();array<U,4>n{};for(auto&a:B)for(auto&b:B)for(auto&c:B)for(int i=0;i<R;i++)for(int j=0;j<R;j++){int m=start;bool ok=true;for(int k=0;k<(int)caps.size();k++){int r=((i>>k)&1)|(((j>>k)&1)<<1);int next=m&~r;bool cover=(m&r)||((next&1)&&b[k]>=a[k])||((next&2)&&c[k]>=a[k]);if(!cover){ok=false;break;}m=next;}if(ok)n[m]++;}return n;}
struct Block{M m;U den;U words;};
map<pair<vector<int>,int>,Block> cache;
Block block(vector<int> c,int t){auto key=make_pair(c,t);if(cache.count(key))return cache[key];U n=countWords(c,t);Block b{};b.words=n;b.den=powu(n,3)*powu(4,c.size());b.m[1]=dp(c,t,1);b.m[3]=dp(c,t,3);b.m[2]={b.m[1][0],b.m[1][2],b.m[1][1],b.m[1][3]};return cache[key]=b;}
M multiply(M a,M b){M c{};for(int i=0;i<4;i++)for(int j=0;j<4;j++)for(int k=0;k<4;k++)c[i][j]+=a[i][k]*b[k][j];return c;}
void matrix(M m){for(auto row:m)for(U x:row)cout<<dec(x)<<" ";}
int main(){int checks=0;for(int d=1;d<=4;d++)for(int t=0;t<=d-1;t++)for(int m=1;m<=3;m++){vector<int>caps(d,1);caps.back()=0;assert(dp(caps,t,m)==brute(caps,t,m));checks++;}for(int t=0;t<=4;t++)for(int m=1;m<=3;m++){assert(dp({2,2,0},t,m)==brute({2,2,0},t,m));checks++;}cout<<"checks "<<checks<<"\n";
M old={{{0,0,0,0},{26297640,2943720,0,0},{26297640,0,2943720,0},{129223159,36413543,36413543,3935513}}};U oldden=1061208000;M orig[5];orig[1]=old;for(int r=2;r<=4;r++)orig[r]=multiply(orig[r-1],old);
cout<<setprecision(14);
int r,na,nb,ta,tb;while(cin>>r>>na>>nb>>ta>>tb){vector<int>a(na),b(nb);for(int&x:a)cin>>x;for(int&x:b)cin>>x;auto A=block(a,ta);U od=powu(oldden,r);long double old1=(long double)sumrow(orig[r][1])/od,old2=(long double)sumrow(orig[r][3])/od;cout<<"profile "<<r<<" "<<na<<" "<<nb<<" "<<ta<<" "<<tb<<" ";for(int x:a)cout<<x<<",";cout<<" ";for(int x:b)cout<<x<<",";cout<<" ";if(nb){auto B=block(b,tb);M m=multiply(A.m,B.m);U den=A.den*B.den;cout<<"words "<<dec(A.words*B.words)<<" den "<<dec(den)<<" matrix ";matrix(m);cout<<" q1ratio "<<(long double)sumrow(m[1])/den/old1<<" q2ratio "<<(long double)sumrow(m[3])/den/old2;cout<<" reset_q1ratio "<<((long double)sumrow(A.m[1])/A.den)*((long double)sumrow(B.m[1])/B.den)/old1<<" reset_q2ratio "<<((long double)sumrow(A.m[3])/A.den)*((long double)sumrow(B.m[3])/B.den)/old2;cout<<" reset_num1 "<<dec(sumrow(A.m[1])*sumrow(B.m[1]))<<" reset_num2 "<<dec(sumrow(A.m[3])*sumrow(B.m[3]));}else{cout<<"words "<<dec(A.words)<<" den "<<dec(A.den)<<" matrix ";matrix(A.m);cout<<" q1ratio "<<(long double)sumrow(A.m[1])/A.den/old1<<" q2ratio "<<(long double)sumrow(A.m[3])/A.den/old2;}cout<<"\n";}
cout<<"unique blocks "<<cache.size()<<"\n";}
