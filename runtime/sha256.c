/*
 * sha256.c  —  JOCKY standalone SHA-256 (public domain, FIPS 180-4)
 * Parameter to sha256_transform renamed to 'blk' to dodge windows.h 'd' macro.
 */
#include "sha256.h"
#include <string.h>
#include <stdio.h>

static const UINT32 K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
    0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
    0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
    0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROR32(x,n)   (((x)>>(n))|((x)<<(32-(n))))
#define BSIG0(x) (ROR32(x,2)^ROR32(x,13)^ROR32(x,22))
#define BSIG1(x) (ROR32(x,6)^ROR32(x,11)^ROR32(x,25))
#define SSIG0(x) (ROR32(x,7)^ROR32(x,18)^((x)>>3))
#define SSIG1(x) (ROR32(x,17)^ROR32(x,19)^((x)>>10))
#define CH(x,y,z)  (((x)&(y))^(~(x)&(z)))
#define MAJ(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))

static void sha256_block(SHA256_CTX *ctx, const BYTE *blk) {
    UINT32 sa,sb,sc,sd,se,sf,sg,sh,t1,t2,w[64];
    int i;
    for (i=0;i<16;i++)
        w[i]=((UINT32)blk[i*4]<<24)|((UINT32)blk[i*4+1]<<16)|
             ((UINT32)blk[i*4+2]<<8)|(UINT32)blk[i*4+3];
    for (;i<64;i++)
        w[i]=SSIG1(w[i-2])+w[i-7]+SSIG0(w[i-15])+w[i-16];
    sa=ctx->h[0];sb=ctx->h[1];sc=ctx->h[2];sd=ctx->h[3];
    se=ctx->h[4];sf=ctx->h[5];sg=ctx->h[6];sh=ctx->h[7];
    for (i=0;i<64;i++){
        t1=sh+BSIG1(se)+CH(se,sf,sg)+K256[i]+w[i];
        t2=BSIG0(sa)+MAJ(sa,sb,sc);
        sh=sg;sg=sf;sf=se;se=sd+t1;
        sd=sc;sc=sb;sb=sa;sa=t1+t2;
    }
    ctx->h[0]+=sa;ctx->h[1]+=sb;ctx->h[2]+=sc;ctx->h[3]+=sd;
    ctx->h[4]+=se;ctx->h[5]+=sf;ctx->h[6]+=sg;ctx->h[7]+=sh;
}

void sha256_init(SHA256_CTX *ctx){
    ctx->datalen=0; ctx->bitlen=0;
    ctx->h[0]=0x6a09e667; ctx->h[1]=0xbb67ae85;
    ctx->h[2]=0x3c6ef372; ctx->h[3]=0xa54ff53a;
    ctx->h[4]=0x510e527f; ctx->h[5]=0x9b05688c;
    ctx->h[6]=0x1f83d9ab; ctx->h[7]=0x5be0cd19;
}

void sha256_update(SHA256_CTX *ctx, const BYTE *data, DWORD len){
    DWORD i;
    for (i=0;i<len;i++){
        ctx->data[ctx->datalen++]=data[i];
        if (ctx->datalen==64){
            sha256_block(ctx,ctx->data);
            ctx->bitlen+=512; ctx->datalen=0;
        }
    }
}

void sha256_final(SHA256_CTX *ctx, BYTE hash[32]){
    DWORD i=ctx->datalen;
    if (i<56){ ctx->data[i++]=0x80; while(i<56) ctx->data[i++]=0; }
    else { ctx->data[i++]=0x80; while(i<64) ctx->data[i++]=0;
           sha256_block(ctx,ctx->data); memset(ctx->data,0,56); }
    ctx->bitlen+=ctx->datalen*8;
    for (i=0;i<8;i++) ctx->data[63-i]=(BYTE)(ctx->bitlen>>(i*8));
    sha256_block(ctx,ctx->data);
    for (i=0;i<4;i++){
        hash[i]   =(ctx->h[0]>>(24-i*8))&0xff;
        hash[i+4] =(ctx->h[1]>>(24-i*8))&0xff;
        hash[i+8] =(ctx->h[2]>>(24-i*8))&0xff;
        hash[i+12]=(ctx->h[3]>>(24-i*8))&0xff;
        hash[i+16]=(ctx->h[4]>>(24-i*8))&0xff;
        hash[i+20]=(ctx->h[5]>>(24-i*8))&0xff;
        hash[i+24]=(ctx->h[6]>>(24-i*8))&0xff;
        hash[i+28]=(ctx->h[7]>>(24-i*8))&0xff;
    }
}

void sha256_hex(const BYTE *data, size_t len, char out[65]){
    SHA256_CTX ctx; BYTE h[32]; int i;
    sha256_init(&ctx);
    sha256_update(&ctx,data,(DWORD)len);
    sha256_final(&ctx,h);
    for (i=0;i<32;i++) snprintf(out+i*2,3,"%02x",h[i]);
    out[64]='\0';
}