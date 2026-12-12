// R81 exact terminal-fusion direct q2 diagnostic; no whole-game security claim.
// Derived from R79 dag-final.cpp (syscoin/PVUGC 9a9ac55); same mode2 gate.
#include <algorithm>
#include <cassert>
#include <iostream>
#include <string>
#include <vector>
#include <array>
using namespace std; using U=__uint128_t;
string dec(U x){string s;do{s+=char('0'+x%10);x/=10;}while(x);reverse(s.begin(),s.end());return s;}
U wordcount(const vector<int>& caps,int s){vector<U>a(s+1);a[0]=1;for(int k:caps){vector<U>b(s+1);for(int i=0;i<=s;i++)for(int j=0;j<=k&&i+j<=s;j++)b[i+j]+=a[i];a.swap(b);}return a[s];}
// type 0: all; 1: B dominates; 2: C dominates; 3: either dominates.
U joint(const vector<int>& caps,int s,int w,int tB,int tC){int d=caps.size()-1,L=s+1,P=L+1;assert(d<=w);if(min(tB,tC)>1)return 0;
 auto id=[=](int a,int b,int c,int m){return (((m*L+a)*L+b)*L+c);};
 auto pi=[=](int a,int b,int c,int m){return (((m*L+a)*P+b)*P+c);};
 vector<U> cur(4*L*L*L),nxt(cur.size()),pref(4*L*P*P);cur[id(0,0,0,3)]=1;
 int pre=0,rem=0;for(int cap:caps)rem+=cap;
 for(int h=0;h<=d;h++){
  int cap=caps[h],lo=max(0,s-rem),hi=min(pre,s);rem-=cap;int nl=max(0,s-rem),nh=min(s,pre+cap);
  int active=(h>=tB?1:0)|(h>=tC?2:0),na=(h+1>=tB?1:0)|(h+1>=tC?2:0);
  fill(pref.begin(),pref.end(),0);fill(nxt.begin(),nxt.end(),0);
  for(int m=1;m<4;m++)for(int a=lo;a<=hi;a++)for(int b=lo;b<=hi;b++)for(int c=lo;c<=hi;c++)pref[pi(a,b+1,c+1,m)]=cur[id(a,b,c,m)]+pref[pi(a,b,c+1,m)]+pref[pi(a,b+1,c,m)]-pref[pi(a,b,c,m)];
  auto box=[&](int a,int m,int bl,int bh,int cl,int ch)->U{bl=max(bl,lo);bh=min(bh,hi);cl=max(cl,lo);ch=min(ch,hi);if(bl>bh||cl>ch)return 0;return pref[pi(a,bh+1,ch+1,m)]-pref[pi(a,bl,ch+1,m)]-pref[pi(a,bh+1,cl,m)]+pref[pi(a,bl,cl,m)];};
  // Both route differences are allowed; m=0 can never recover, since d<=w.
  struct T{int m,n,type;};vector<T> ts;
  for(int m=1;m<4;m++){
   if(h==d){int e=m&active;if(e)ts.push_back({m,3,e});continue;}
   for(int r=0;r<4;r++){int n=m&~r;if(!n||!(m&na))continue;if(!((m&active)||(n&na)))continue;bool sibling=(m&na&r)!=0;int e=n&active;if(sibling||e)ts.push_back({m,n,sibling?0:e});}
  }
  for(auto [m,n,type]:ts)for(int a=nl;a<=nh;a++)for(int x=max(0,a-hi);x<=min(cap,a-lo);x++)for(int b=nl;b<=nh;b++)for(int c=nl;c<=nh;c++){
   int bl=b-cap,bh=b,cl=c-cap,ch=c;U all=box(a-x,m,bl,bh,cl,ch),v=0;if(!all)continue;
   if(type==0)v=all;else if(type==1)v=box(a-x,m,bl,b-x,cl,ch);else if(type==2)v=box(a-x,m,bl,bh,cl,c-x);else v=all-box(a-x,m,b-x+1,bh,c-x+1,ch);
   nxt[id(a,b,c,n)]+=v;
  }
  cur.swap(nxt);pre+=cap;
 }
 return cur[id(s,s,s,3)];
}
void words(const vector<int>&c,int t,vector<int>&p,vector<vector<int>>&o){if(p.size()==c.size()){if(!t)o.push_back(p);return;}for(int x=0;x<=c[p.size()]&&x<=t;x++){p.push_back(x);words(c,t-x,p,o);p.pop_back();}}
int forget(int x,int w){return x?w-__builtin_ctz((unsigned)x):0;}
U brute(const vector<int>&c,int s,int w,int B,int C){vector<vector<int>>W;vector<int>p;words(c,s,p,W);int d=c.size()-1,R=1<<d,mask=(1<<w)-1;U n=0;for(auto&a:W)for(auto&b:W)for(auto&z:W)for(int i=0;i<R;i++)for(int j=0;j<R;j++){int ob=B,oc=C;bool ok=true;for(int h=0;h<d;h++){int rb=i>>h&1,rc=j>>h&1,nb=((ob<<1)|rb)&mask,nc=((oc<<1)|rc)&mask;bool cv=(!ob&&(rb||b[h]>=a[h]))||(!oc&&(rc||z[h]>=a[h]))||nb==1||nc==1;cv=cv&&(!ob||!oc||!nb||!nc);ok=ok&&cv;ob=nb;oc=nc;}if(ok&&((!ob&&b[d]>=a[d])||(!oc&&z[d]>=a[d])))n++;}return n;}
int main(int argc,char**argv){if(argc<2)return 2;string arg=argv[1];if(arg=="test"){int checks=0;for(int w=1;w<=3;w++)for(int d=1;d<=w;d++)for(int s=0;s<=d+1;s++){vector<int> c(d+1,1);for(int b=0;b<(1<<w);b++)for(int z=0;z<(1<<w);z++){assert(joint(c,s,w,forget(b,w),forget(z,w))==brute(c,s,w,b,z));checks++;}}for(int d=1;d<=3;d++)for(int s=0;s<=2*d+2;s++){vector<int>c(d+1,2);for(int b=0;b<(1<<d);b++)for(int z=0;z<(1<<d);z++){assert(joint(c,s,d,forget(b,d),forget(z,d))==brute(c,s,d,b,z));checks++;}}cout<<"tiny_checks "<<checks<<endl;return 0;}
 int p=stoi(arg),s=p?39:31;vector<int>caps(10,p?9:7);if(p)caps[0]=8;U N=wordcount(caps,s),den=N*N*N*(U(1)<<18);cout<<"profile "<<p<<" N "<<dec(N)<<" den "<<dec(den)<<endl;for(int a=0;a<=1;a++)for(int b=a;b<=9;b++){if(argc>=3&&a!=stoi(argv[2]))continue;U n=joint(caps,s,9,a,b);cout<<a<<" "<<b<<" "<<dec(n)<<endl;}}
