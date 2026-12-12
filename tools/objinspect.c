/* Offline inspector: bpf_object__open only (NO load, NO kernel interaction beyond BTF read). */
#include <stdio.h>
#include <bpf/libbpf.h>
int main(int argc,char**argv){ if(argc<2)return 2; libbpf_set_print(NULL);
 struct bpf_object*o=bpf_object__open_file(argv[1],NULL); if(!o||libbpf_get_error(o)){fprintf(stderr,"open failed\n");return 1;}
 struct bpf_map*m; bpf_object__for_each_map(m,o) printf("MAP %s type=%d key=%u val=%u max=%u flags=0x%x\n",bpf_map__name(m),bpf_map__type(m),bpf_map__key_size(m),bpf_map__value_size(m),bpf_map__max_entries(m),bpf_map__map_flags(m));
 struct bpf_program*p; bpf_object__for_each_program(p,o) printf("PROG %s sec=%s type=%d attach=%d insns=%zu\n",bpf_program__name(p),bpf_program__section_name(p),bpf_program__type(p),bpf_program__expected_attach_type(p),bpf_program__insn_cnt(p));
 bpf_object__close(o); return 0;}
