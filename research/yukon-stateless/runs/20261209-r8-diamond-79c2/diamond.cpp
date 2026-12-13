#include <iostream>
#include <vector>
#include <algorithm>
#include <set>
#include <cmath>
#include <string>
using namespace std; using I=__uint128_t; using A=vector<I>;
string dec(I n){string s;do{s+=char('0'+n%10);n/=10;}while(n);reverse(s.begin(),s.end());return s;}
A interval(const A&a,int l,int h){int V=a.size()-1; A z(V+1);if(h<l)return z;I s=0;for(int i=0;i<=V;i++){if(i>=l)s+=a[i-l];if(i>h)s-=a[i-h-1];z[i]=s;}return z;}
void shiftadd(A& a,const A& b,int s){for(int i=s;i<(int)a.size();i++)a[i]+=b[i-s];}
A one(const A&a,int T,int b,int c,int d){int w=2*c+2;A z=interval(a,0,b);for(int j=1;j<d;j++)shiftadd(z,a,b+j*w);shiftadd(z,interval(a,b+d*w,T),0);return z;}
A two(const A&a,int b,int c,int d){A z(a.size()),p=interval(interval(a,0,c),0,c);for(int j=0;j<d;j++)shiftadd(z,p,b+j*(2*c+2)+1);return z;}
A count(int k,int W,int V,int T,int b,int c,int d){vector<A> F(1,A(V+1));F[0][0]=1;for(int i=0;i<k;i++){vector<A> G(min(i+1,W-k)+1,A(V+1));for(int t=0;t<(int)G.size();t++){if(t<(int)F.size())G[t]=one(F[t],T,b,c,d);if(t)shiftadd(G[t],two(F[t-1],b,c,d),0);}F.swap(G);}A z(V+1);for(auto&a:F)shiftadd(z,a,0);return z;}
void brute(const vector<pair<int,int>>&loc,vector<A>&h,int k,int f,int r){if(!k){h[f][r]++;return;}for(auto [t,s]:loc)brute(loc,h,k-1,f+t-1,r+s);}
void tiny(){int n=0;for(int k=1;k<=4;k++)for(int c=0;c<=2;c++)for(int d=1;d<=2;d++)for(int b=0;b<=2;b++){int T=b+d*(2*c+2)+1,V=k*T;vector<pair<int,int>>loc;for(int r=0;r<=T;r++)if(r<=b||r>=b+d*(2*c+2)||(r-b)%(2*c+2)==0)loc.push_back({1,r});for(int j=0;j<d;j++)for(int a=0;a<=c;a++)for(int z=0;z<=c;z++)loc.push_back({2,b+j*(2*c+2)+1+a+z});if(pow(loc.size(),k)>500000)continue;vector<A>h(k+1,A(V+1));brute(loc,h,k,0,0);A sum(V+1);for(int W=k;W<=2*k;W++){shiftadd(sum,h[W-k],0);if(sum!=count(k,W,V,T,b,c,d))abort();n++;}}cout<<"tiny checks "<<n<<endl;}
void screen(int W,int V,int budget){I best=0;int K=0,T0=0,B=0,C=0,D=0,S=0,n=0;for(int k=(W+1)/2;k<=W;k++){int T=budget/k;for(int d=1;d<=4;d++){set<int>caps={0,1,2,3,4,6,8,10,12,16,20,24,32,40,48,max(0,(T/d-2)/2)};for(int c:caps){if(d*(2*c+2)>T)continue;int extra=T-d*(2*c+2);for(int b:set<int>{0,extra/4,extra/2,3*extra/4,extra}){A a=count(k,W,V,T,b,c,d);auto it=max_element(a.begin(),a.end());n++;if(*it>best){best=*it;K=k;T0=T;B=b;C=c;D=d;S=it-a.begin();}}}}}cout<<"screen W V budget profiles N k T b c d rank log2 "<<W<<' '<<V<<' '<<budget<<' '<<n<<' '<<dec(best)<<' '<<K<<' '<<T0<<' '<<B<<' '<<C<<' '<<D<<' '<<S<<' '<<log2((long double)best)<<endl;}
int main(){tiny();screen(21,399,950);screen(20,444,1134);screen(20,444,1500);screen(20,444,2000);screen(20,444,3000);return 0;}
