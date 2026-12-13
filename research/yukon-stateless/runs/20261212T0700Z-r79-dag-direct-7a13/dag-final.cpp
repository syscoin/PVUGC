// R79: exact direct coverage only, not a security upper bound.
// Coordinates have a forward-chain opening and the other outgoing edge endpoint.
// Relative route bits are sampled uniformly; initial owner differences uniform.
#include <algorithm>
#include <cassert>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>
using namespace std; using U=__uint128_t;
// mode=0 chain/sibling disclosure only; mode=1 add opened-child sibling;
// mode=2 add opened-child sibling AND per-layer owner-or-target-child gate.
int mode=0;
string dec(U x){string s;do{s+=char('0'+x%10);x/=10;}while(x);reverse(s.begin(),s.end());return s;}
int forget(int x,int w){return x?w-__builtin_ctz((unsigned)x):0;}
U wordsN(const vector<int>&c,int t){vector<U>a(t+1);a[0]=1;for(int k:c){vector<U>b(t+1);for(int i=0;i<=t;i++)for(int x=0;x<=k&&i+x<=t;x++)b[i+x]+=a[i];a.swap(b);}return a[t];}
// tB,tC are times initial XOR differences vanish. d<=w, so a route mismatch cannot disappear during the internal path.
U joint(const vector<int>&caps,int t,int w,int k,int tB,int tC,int req,int extraB=0,int extraC=0){int L=t+1,d=caps.size()-1;int kb=max(extraB,(req&1)?k:0),kc=max(extraC,(req&2)?k:0);assert(d<=w&&kb<=w&&kc<=w);if((kb>d&&tB>w-kb+d)||(kc>d&&tC>w-kc+d))return 0;
 auto id=[=](int a,int b,int c,int m){return (((a*L+b)*L+c)*4+m);};vector<U>cur(L*L*L*4),nxt(cur.size());cur[id(0,0,0,3)]=1;int pre=0,rem=0;for(int c:caps)rem+=c;
 for(int h=0;h<=d;h++){int cap=caps[h];rem-=cap;fill(nxt.begin(),nxt.end(),0);int lo=max(0,t-rem-cap),hi=min(pre,t),active=(h>=tB?1:0)|(h>=tC?2:0);
 for(int a=lo;a<=hi;a++)for(int b=lo;b<=hi;b++)for(int c=lo;c<=hi;c++)for(int m=0;m<4;m++){U v=cur[id(a,b,c,m)];if(!v)continue;int na=(h+1>=tB?1:0)|(h+1>=tC?2:0);if(h<d&&!(m&(mode?na:active)))continue;
 for(int x=max(0,t-rem-a);x<=cap&&a+x<=t;x++)for(int y=max(0,t-rem-b);y<=cap&&b+y<=t;y++)for(int z=max(0,t-rem-c);z<=cap&&c+z<=t;z++){
 if(h==d){if((!(req&1)||y>=x)&&(!(req&2)||z>=x))nxt[id(a+x,b+y,c+z,m)]+=v;continue;}
 int dom=(y>=x?1:0)|(z>=x?2:0);for(int r=0;r<4;r++){if((h>=d-kb&&(r&1))||(h>=d-kc&&(r&2)))continue;int next=m&~r;bool cover=(m&(mode?na:active)&r)||(next&active&dom);if(mode==2)cover=cover&&((m&active)||(next&na));if(cover)nxt[id(a+x,b+y,c+z,next)]+=v;}}}cur.swap(nxt);pre+=cap;}
 U n=0;for(int m=0;m<4;m++)n+=cur[id(t,t,t,m)];return n;}
U count(const vector<int>&c,int s,int w,int k,int a,int b){if(mode?(a>1&&b>1):(a&&b))return 0;U x=joint(c,s,w,k,a,b,1),y=a==b?x:joint(c,s,w,k,a,b,2),z=joint(c,s,w,k,a,b,3);assert(z<=x&&z<=y);return x+y-z;}
U weight(int t){return t?U(1)<<(t-1):1;}
void words(const vector<int>&c,int t,vector<int>&p,vector<vector<int>>&o){if(p.size()==c.size()){if(!t)o.push_back(p);return;}for(int x=0;x<=c[p.size()]&&x<=t;x++){p.push_back(x);words(c,t-x,p,o);p.pop_back();}}
int cls(int a){return a==0?0:a%64==0?1:a%8==0?2:3;}
U brute(const vector<int>&c,int s,int w,int k,int B,int C,U* bins=nullptr){vector<vector<int>>W;vector<int>p;words(c,s,p,W);int d=c.size()-1,R=1<<d,F=R-1,mask=(1<<w)-1,gmask=(1<<k)-1;U n=0;for(auto&a:W)for(auto&b:W)for(auto&z:W)for(int i=0;i<R;i++)for(int j=0;j<R;j++){int ob=B,oc=C;bool ok=true;for(int h=0;h<d;h++){int rb=i>>h&1,rc=j>>h&1,nb=((ob<<1)|rb)&mask,nc=((oc<<1)|rc)&mask;bool cv=(!ob&&(rb||b[h]>=a[h]))||(!oc&&(rc||z[h]>=a[h]));if(mode)cv=cv||nb==1||nc==1;if(mode==2)cv=cv&&(!ob||!oc||!nb||!nc);ok=ok&&cv;ob=nb;oc=nc;}if(ok&&((!(ob&gmask)&&b[d]>=a[d])||(!(oc&gmask)&&z[d]>=a[d]))){n++;if(bins)bins[4*cls(ob)+cls(oc)]++;}}return n;}
vector<U> transferRow(const vector<int>&c,int s,int w,int a,int b){U both=joint(c,s,w,w,a,b,3),x[4],y[4];int K[4]={9,6,3,0};for(int i=0;i<4;i++){x[i]=joint(c,s,w,w,a,b,1,0,K[i]);y[i]=joint(c,s,w,w,a,b,2,K[i],0);}assert(x[0]+y[0]>=both);vector<U> row(16);row[0]=x[0]+y[0]-both;for(int i=1;i<4;i++){assert(x[i]>=x[i-1]&&y[i]>=y[i-1]);row[i]=x[i]-x[i-1];row[4*i]=y[i]-y[i-1];}U sum=0;for(U n:row)sum+=n;assert(sum==count(c,s,w,w,a,b));return row;}
int main(int argc,char**argv){if(argc==2 && string(argv[1]).rfind("screen",0)==0){int select=atoi(argv[1]+6);assert(select>=0&&select<=2);for(mode=select;mode<=select;mode++){int checks=0;for(int w=1;w<=3;w++)for(int d=1;d<=w;d++)for(int s=0;s<=d+1;s++)for(int k=0;k<=w;k++){vector<int>c(d+1,1);for(int b=0;b<(1<<w);b++)for(int z=0;z<(1<<w);z++){assert(count(c,s,w,k,forget(b,w),forget(z,w))==brute(c,s,w,k,b,z));checks++;}}cout<<"mode "<<mode<<" tiny_checks "<<checks<<endl;
 vector<int>c={6,7,7,7,7,7,7,8};int s=24,w=9,d=c.size()-1;U N=wordsN(c,s),D=N*N*N*(U(1)<<(2*d));cout<<"N "<<dec(N)<<" D "<<dec(D)<<endl;
 for(int k=1;k<=w;k++){U a=count(c,s,w,k,0,0),sum=a;cout<<"k="<<k<<" same="<<dec(a);for(int t=1;t<=w;t++){U b=count(c,s,w,k,0,t);sum+=2*weight(t)*b;cout<<" t"<<t<<"="<<dec(b);}for(int t=1;t<=w;t++){U b=count(c,s,w,k,1,t);sum+=(t==1?1:2)*weight(1)*weight(t)*b;cout<<" pair1_"<<t<<"="<<dec(b);}U den=D*(U(1)<<(2*w));int edge=0;for(int h=0;h<d;h++)edge+=2*(1<<w)*(c[h]+1);int guard=(1<<w)+c.back()*(1<<k);cout<<" num="<<dec(sum)<<" den="<<dec(den)<<" avg="<<setprecision(15)<<(long double)sum/(long double)den<<" cross_inflation="<<(long double)sum/(long double)a<<" edge="<<edge<<" guard="<<guard<<" total="<<edge+guard<<endl;}
}
 return 0;}
 mode=2;int tc=0;for(int s=0;s<=3;s++)for(int a:{0,1,2,3,6,9})for(int b:{0,1,2,3,6,9}){vector<int> tiny={1,1,1};U bins[16]={};brute(tiny,s,9,9,a?1<<(9-a):0,b?1<<(9-b):0,bins);auto row=transferRow(tiny,s,9,a,b);for(int i=0;i<16;i++)assert(row[i]==bins[i]);tc++;}cerr<<"transfer tiny_checks "<<tc<<endl;
 vector<int>c={6,7,7,7,7,7,7,8};int s=24,w=9;U N=wordsN(c,s),D=N*N*N*(U(1)<<14);cout<<"transfer_den "<<dec(D)<<endl;
 for(int a=0;a<=w;a++)for(int b=0;b<=w;b++){if(a>1&&b>1)continue;auto row=transferRow(c,s,w,a,b);cout<<"transfer "<<a<<" "<<b;for(U n:row)cout<<" "<<dec(n);cout<<endl;}
}
