/* Standalone arithmetic bit decoder; not integrated with the contest VM. */
typedef unsigned U;
typedef struct { U lo,hi,code,at; const unsigned char *buf; } State;
U decode_bit(State *s,U p){
 U lo=s->lo,hi=s->hi,c=s->code,at=s->at;
 U cut=lo+((hi-lo+1)*p>>12)-1;
 U b=c>cut;
 if(b)lo=cut+1;else hi=cut;
 for(;;){
   U sub;
   if(hi<32768)sub=0;
   else if(lo>=32768)sub=32768;
   else if(lo>=16384&&hi<49152)sub=16384;
   else break;
   lo=(lo-sub)*2;hi=(hi-sub)*2+1;
   c=(c-sub)*2+((s->buf[at>>3]>>(at&7))&1);at++;
 }
 s->lo=lo;s->hi=hi;s->code=c;s->at=at;return b;
}
