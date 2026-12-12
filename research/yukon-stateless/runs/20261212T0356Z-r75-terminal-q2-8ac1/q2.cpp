#include <algorithm>
#include <array>
#include <cassert>
#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
using namespace std; using U=__uint128_t;
string dec(U x){if(!x)return "0";string s;while(x){s+=char('0'+x%10);x/=10;}reverse(s.begin(),s.end());return s;}
// A live source either diverges at this coordinate (supplies sibling, then dies)
// or follows target route (supplies if its chain digit dominates). Dead sources
// have two free route choices but supply nothing. Enumerate the two route bits.
array<int,4> tr(int live,int a,int b,int c){array<int,4> z{};for(int r=0;r<4;r++) {int next=live&~r; bool cover=(live&r)||((next&1)&&b>=a)||((next&2)&&c>=a);if(cover)z[next]++;}return z;}
U countWords(vector<int> caps,int t){vector<U> a(t+1);a[0]=1;for(int k:caps){vector<U>b(t+1);for(int i=0;i<=t;i++)for(int x=0;x<=k&&i+x<=t;x++)b[i+x]+=a[i];a.swap(b);}return a[t];}
U dp(vector<int> caps,int t){int L=t+1; auto id=[=](int a,int b,int c,int m){return (((a*L+b)*L+c)*4+m);};vector<U> cur(L*L*L*4),nxt(cur.size());cur[id(0,0,0,3)]=1;int pre=0,rem=0;for(int c:caps)rem+=c;
for(int cap:caps){rem-=cap;fill(nxt.begin(),nxt.end(),0);int lo=max(0,t-rem-cap),hi=min(pre,t);for(int a=lo;a<=hi;a++)for(int b=lo;b<=hi;b++)for(int c=lo;c<=hi;c++)for(int m=1;m<4;m++){U v=cur[id(a,b,c,m)];if(!v)continue;for(int x=max(0,t-rem-a);x<=cap&&a+x<=t;x++)for(int y=max(0,t-rem-b);y<=cap&&b+y<=t;y++)for(int z=max(0,t-rem-c);z<=cap&&c+z<=t;z++){auto w=tr(m,x,y,z);for(int q=0;q<4;q++)if(w[q])nxt[id(a+x,b+y,c+z,q)]+=v*w[q];}}cur.swap(nxt);pre+=cap;}
U n=0;for(int m=0;m<4;m++)n+=cur[id(t,t,t,m)];return n;}
void words(const vector<int>&caps,int t,vector<int>&p,vector<vector<int>>&out){if(p.size()==caps.size()){if(t==0)out.push_back(p);return;}for(int x=0;x<=caps[p.size()]&&x<=t;x++){p.push_back(x);words(caps,t-x,p,out);p.pop_back();}}
U brute(vector<int>caps,int t){vector<vector<int>>B;vector<int>p;words(caps,t,p,B);int R=1<<caps.size(),F=R-1;U n=0;for(auto&a:B)for(auto&b:B)for(auto&c:B)for(int i=0;i<R;i++)for(int j=0;j<R;j++){auto mask=[&](const vector<int>&v,int r){int m=0;for(int k=0;k<(int)caps.size();k++){if(r>>k&1){m|=1<<k;break;}if(v[k]>=a[k])m|=1<<k;}return m;};if((mask(b,i)|mask(c,j))==F)n++;}return n;}
// Old 47-word weighted 3-coordinate codebook. Each block has independent rank and route.
array<array<U,4>,4> oldMatrix(){vector<vector<int>>B;vector<int>p;words({8,8,6},9,p,B);vector<int>w={5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7};assert(B.size()==w.size());array<array<U,4>,4>M{};for(int i=0;i<47;i++)for(int j=0;j<47;j++)for(int k=0;k<47;k++)for(int m=1;m<4;m++){array<U,4>v{};v[m]=1;for(int h=0;h<3;h++){array<U,4>z{};for(int a=1;a<4;a++){auto f=tr(a,B[i][h],B[j][h],B[k][h]);for(int b=0;b<4;b++)z[b]+=v[a]*f[b];}v=z;}for(int a=0;a<4;a++)M[m][a]+=v[a]*w[i]*w[j]*w[k];}return M;}
// Long double here is display only: exact block matrix and proposed counts printed.
int main(){int checks=0;for(int d=1;d<=4;d++)for(int t=0;t<=d-1;t++){vector<int>caps(d,1);caps.back()=0;assert(dp(caps,t)==brute(caps,t));checks++;}for(int t=0;t<=4;t++){assert(dp({2,2,0},t)==brute({2,2,0},t));checks++;}cout<<"checks "<<checks<<"\n";auto M=oldMatrix();for(auto&row:M){for(auto v:row)cout<<dec(v)<<" ";cout<<"\n";}long double old[5]={};array<long double,4> v={0,0,0,1};long double norm=255.L*255*255*64;for(int r=1;r<=4;r++){array<long double,4>z{};for(int a=0;a<4;a++)for(int b=0;b<4;b++)z[b]+=v[a]*(long double)M[a][b]/norm;v=z;for(auto x:v)old[r]+=x;cout<<setprecision(16)<<"old "<<r<<" "<<old[r]<<"\n";}array<U,4> iv={0,0,0,1};U iden=1;for(int r=1;r<=4;r++){array<U,4> z{};for(int a=0;a<4;a++)for(int b=0;b<4;b++)z[b]+=iv[a]*M[a][b];iv=z;iden*=U(255)*255*255*64;U n=0;for(U x:iv)n+=x;cout<<"old_exact "<<r<<" "<<dec(n)<<" "<<dec(iden)<<"\n";}vector<pair<vector<int>,int>> P={{{8,8,8,8,8,8,8,0},25},{{7,8,8,8,8,8,8,0},24},{{7,7,8,8,8,8,8,8,8,8,0},34},{{5,5,5,6,6,6,6,6,6,6,0},25}};// Also screen order sensitivity and two plain zero guards, with distinct-capacity gate.
for(int i=0;i<7;i++){auto c=vector<int>(7,8);c[i]=7;c.push_back(0);P.push_back({c,24});}
for(int i=0;i<10;i++){auto c=vector<int>(10,6);for(int j=0;j<3;j++)c[(i+j)%10]=5;c.push_back(0);P.push_back({c,25});}
for(int r=3;r<=4;r++){int d=3*r-1,k=d-2;for(int c=7;c<=10;c++){for(int t=0;t<=k*c;t++){if(k*c+t+d>34*r-13)continue;vector<int> caps(k,c);caps.push_back(0);caps.push_back(0);U n=countWords(caps,t);U minimum=r==3?207646:9759362;if(n<minimum)continue;P.push_back({caps,t});break;}}}
for(auto [caps,t]:P){int r=(caps.size()+1)/3;U n=countWords(caps,t),num=dp(caps,t),den=n*n*n*(U(1)<<(2*caps.size()));long double p=(long double)num/(long double)den;cout<<"profile ";for(int c:caps)cout<<c<<",";cout<<" t="<<t<<" words="<<dec(n)<<" num="<<dec(num)<<" den="<<dec(den)<<" p="<<p<<" ratio="<<p/old[r]<<"\n";}}
