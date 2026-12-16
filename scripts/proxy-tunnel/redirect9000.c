#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <poll.h>
static int (*real_connect)(int,const struct sockaddr*,socklen_t)=0;
static int send_all(int fd,const char*buf,int len){
  int off=0;
  while(off<len){
    ssize_t s=send(fd,buf+off,len-off,0);
    if(s>0){off+=s;continue;}
    if(s<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){
      struct pollfd p={.fd=fd,.events=POLLOUT};
      if(poll(&p,1,10000)<=0) return -1;
      continue;
    }
    return -1;
  }
  return 0;
}
int connect(int fd,const struct sockaddr*addr,socklen_t len){
  if(!real_connect) real_connect=dlsym(RTLD_NEXT,"connect");
  if(addr && addr->sa_family==AF_INET && len>=sizeof(struct sockaddr_in)){
    struct sockaddr_in in; memcpy(&in,addr,sizeof in);
    unsigned port=ntohs(in.sin_port);
    unsigned char ip[4]; memcpy(ip,&in.sin_addr,4);
    if(port==9000 && ip[0]!=127){
      char target[64]; int tl=snprintf(target,sizeof target,"TARGET %u.%u.%u.%u:%u\n",ip[0],ip[1],ip[2],ip[3],port);
      struct sockaddr_in local; memset(&local,0,sizeof local);
      local.sin_family=AF_INET; local.sin_port=htons(19000);
      inet_pton(AF_INET,"127.0.0.1",&local.sin_addr);
      int r=real_connect(fd,(struct sockaddr*)&local,sizeof local);
      int saved=errno;
      if(r<0 && saved==EINPROGRESS){
        /* Tokio uses non-blocking connect: wait for completion, then
           inject the TARGET header before the caller can write. */
        struct pollfd p={.fd=fd,.events=POLLOUT};
        if(poll(&p,1,15000)>0){
          int err=0; socklen_t el=sizeof err;
          if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&el)==0 && err==0){
            if(send_all(fd,target,tl)==0){ errno=EINPROGRESS; return -1; }
          }
        }
        errno=saved; return -1;
      }
      if(r==0) send_all(fd,target,tl);
      errno=saved;
      return r;
    }
  }
  return real_connect(fd,addr,len);
}
