# Generate the multi-guard screens and independent small brute check from terminal-q2.cpp.
from pathlib import Path
base=Path('terminal-q2.cpp').read_text()
s=base.replace('int tB,int tC){int d=caps.size()-1','int tB,int tC,int guards=1){int d=caps.size()-guards').replace('for(int h=0;h<=d;h++)','for(int h=0;h<(int)caps.size();h++)').replace('int active=(h>=tB?1:0)|(h>=tC?2:0),na=(h+1>=tB?1:0)|(h+1>=tC?2:0);','int active=(min(h,d)>=tB?1:0)|(min(h,d)>=tC?2:0),na=(h+1>=tB?1:0)|(h+1>=tC?2:0);').replace('if(h==d){int e=m&active;if(e)ts.push_back({m,3,e});continue;}','if(h>=d){int e=m&active;if(e)ts.push_back({m,h==(int)caps.size()-1?3:m,e});continue;}')
s=s[:s.index('void words(')]
main10='''int main(){for(int g=1;g<=4;g++){int d=10-g;for(int cap:{7,8,9}){int sum=min(cap*5,138-10-10*cap);if(sum<0)continue;vector<int> c(10,cap);U N=wordcount(c,sum),den=N*N*N*(U(1)<<(2*d));U floor=U(47)*47*47*116*(U(1)<<(11-d));if(N<floor)continue;cout<<g<<" "<<cap<<" "<<sum<<" "<<dec(N)<<" "<<dec(den);for(int a=0;a<=1;a++)for(int b=a;b<=9;b++)cout<<" "<<dec(joint(c,sum,9,a,b,g));cout<<endl;}}}
'''
main11='''int main(){for(int g=2;g<=4;g++){int d=11-g;for(int cap:{7,8,9}){int sum=min(cap*11/2,151-11-11*cap);if(sum<0)continue;vector<int> c(11,cap);U N=wordcount(c,sum),den=N*N*N*(U(1)<<(2*d));U floor=U(47)*47*47*116*(U(1)<<(11-d));if(N<floor)continue;cout<<g<<" "<<cap<<" "<<sum<<" "<<dec(N)<<" "<<dec(den);for(int a=0;a<=1;a++)for(int b=a;b<=9;b++)cout<<" "<<dec(joint(c,sum,9,a,b,g));cout<<endl;}}}
'''
t=base[base.index('void words('):base.index('int main(')].replace('int B,int C){','int B,int C,int guards){').replace('int d=c.size()-1','int d=c.size()-guards').replace('if(ok&&((!ob&&b[d]>=a[d])||(!oc&&z[d]>=a[d])))n++;','for(int h=d;h<(int)c.size();h++)ok=ok&&((!ob&&b[h]>=a[h])||(!oc&&z[h]>=a[h]));if(ok)n++;')
mainTest='''int main(){int checks=0;for(int w=1;w<=3;w++)for(int d=1;d<=w;d++)for(int g=1;g<=3;g++)for(int sum=0;sum<=d+g;sum++){vector<int> c(d+g,1);for(int b=0;b<(1<<w);b++)for(int z=0;z<(1<<w);z++){assert(joint(c,sum,w,forget(b,w),forget(z,w),g)==brute(c,sum,w,b,z,g));checks++;}}cout<<"multi_guard_tiny_checks "<<checks<<endl;}
'''
for name,content in [('multi-guard.cpp',s+main10),('multi-guard-11.cpp',s+main11),('multi-guard-test.cpp',s+t+mainTest)]:
    Path(name).write_text(content)
