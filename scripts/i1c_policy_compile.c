#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc,char **argv) {
 if(argc!=3)return 2;
 FILE *f=fopen(argv[1],"rb"); if(!f)return 2;
 fseek(f,0,SEEK_END); long n=ftell(f); rewind(f);
 char *s=calloc(n+1,1); if(!s || fread(s,1,n,f)!=(size_t)n)return 2; fclose(f);
 cil_db_t *db=NULL; cil_db_init(&db); cil_set_mls(db,1); cil_set_multiple_decls(db,1);
 /* Fail closed on unknown classes/permissions. Without this the CIL
    default is SEPOL_ALLOW_UNKNOWN (config bit 4), which the kernel
    reports as deny_unknown=0; the runtime verifier requires deny. */
 cil_set_handle_unknown(db,SEPOL_DENY_UNKNOWN);
 sepol_policydb_t *p=NULL;
 if(cil_add_file(db,argv[1],s,n)||cil_compile(db)||cil_build_policydb(db,&p))return 1;
 sepol_policy_file_t *pf=NULL; if(sepol_policy_file_create(&pf))return 2;
 f=fopen(argv[2],"wb"); if(!f)return 2; sepol_policy_file_set_fp(pf,f);
 int rc=sepol_policydb_write(p,pf); fclose(f); sepol_policy_file_free(pf);
 sepol_policydb_free(p); cil_db_destroy(&db); free(s); return rc?1:0;
}
