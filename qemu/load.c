#include <grp.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/mman.h>
static void fail(const char *s){perror(s);exit(1);}
static void mark(const char *path,const char *label){
 if(setxattr(path,"security.selinux",label,strlen(label)+1,0))fail(path);
 int fd=open(path,O_RDWR|O_CLOEXEC);
 if(fd>=0||errno!=EACCES){fprintf(stderr,"Expected SELinux denial on %s\n",path);exit(1);}
 printf("OCU: external open denied on %s\n",path);
}
static void check_exec(const char *path,const char *expected){
 char ctx[256]={0};
 ssize_t n=getxattr(path,"security.selinux",ctx,sizeof(ctx)-1);
 if(n<0)fail(path);
 printf("OCU: %s -> %s\n",path,ctx);
 if(strcmp(ctx,expected)){fprintf(stderr,"OCU: wrong executable context\n");exit(1);}
}
static void launch(int app){
 uid_t uid=app?1100:101;
 gid_t gid=app?1100:102;
 struct rlimit zero={0,0};
 umask(0077);
 if(setrlimit(RLIMIT_CORE,&zero)||setgroups(0,NULL)||setgid(gid)||setuid(uid)||
    getuid()!=uid||geteuid()!=uid||getgid()!=gid||getegid()!=gid||
    prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))fail("drop privileges");
 char *env[]={"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C",NULL};
 if(app){
  int logfd=open("Data/console.log",O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_NONBLOCK,0600);
  struct stat st;
  if(logfd<0||fstat(logfd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=uid||
     st.st_nlink!=1||(st.st_mode&077)||dup2(logfd,1)<0||dup2(logfd,2)<0)fail("private console log");
  if(logfd>2)close(logfd);
  char *args[]={"./ocu_example",NULL};
  execve("/opt/ocu/ocu_example",args,env);
 }else{
  char *args[]={"tee-supplicant","-d","/dev/teepriv0",NULL};
  execve("/usr/sbin/tee-supplicant",args,env);
 }
 fail("service exec");
}
int main(int argc,char **argv){
 if(geteuid()!=0)return 1;
 if(argc==2 && !strcmp(argv[1],"app"))launch(1);
 if(argc==2 && !strcmp(argv[1],"supp"))launch(0);
 if(argc!=1)return 1;
 struct stat st;
 int p=open("/etc/ocu.policy",O_RDONLY);
 if(p<0||fstat(p,&st)||st.st_size<=0)fail("policy");
 void *v=mmap(NULL,st.st_size,PROT_READ,MAP_PRIVATE,p,0);
 if(v==MAP_FAILED)fail("mmap");
 int fd=open("/sys/fs/selinux/load",O_WRONLY);
 if(fd<0||write(fd,v,st.st_size)!=st.st_size)fail("policy load");
 close(fd);
 char c=0;
 fd=open("/sys/fs/selinux/enforce",O_RDONLY);
 if(fd<0||read(fd,&c,1)!=1||c!='1')fail("enforcing required");
 check_exec("/usr/sbin/tee-supplicant","user_u:object_r:ocu_supp_exec_t");
 check_exec("/opt/ocu/ocu_example","user_u:object_r:ocu_app_exec_t");
 mark("/dev/tee0","user_u:object_r:ocu_tee_t");
 mark("/dev/teepriv0","user_u:object_r:ocu_priv_t");
 return 0;
}
