#define main old_main
#include "diamond.cpp"
#undef main
int main(){for(int k=10;k<=20;k++){I best=0;int B=0,C=0;for(int b=0;b<=150;b+=2)for(int c: {1,2,4,8,12,16,24,32,48,64,100,222,444}){A a=count(k,20,444,1200,b,c,1);if(a[444]>best){best=a[444];B=b;C=c;}}cout<<k<<' '<<dec(best)<<' '<<log2((long double)best)<<' '<<B<<' '<<C<<endl;}}
