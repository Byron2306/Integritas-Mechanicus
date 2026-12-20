# FOEDUS P3.1E3 exec-enforce against gen14 Valinor (6.12.111-valinor) + gen15/gen18 production candidates.
# Offline only: nothing here loads BPF, attaches LSM hooks, or touches /sys/fs/bpf.
CLANG    ?= clang
BPFTOOL  ?= /usr/sbin/bpftool
OUT      ?= build-art
BPF_SRC  := bpf/arda_physical_lsm.foedus-exec-enforce.c
OBJ      := $(OUT)/arda_physical_lsm.foedus-exec-enforce.o
GEN15_SRC := bpf/arda_physical_lsm.foedus-gen15.c
GEN15_OBJ := $(OUT)/arda_physical_lsm.foedus-gen15.o
GEN18_SRC := bpf/arda_physical_lsm.foedus-gen18.c
GEN18_OBJ := $(OUT)/arda_physical_lsm.foedus-gen18.o
LIBBPF   := $(shell pkg-config --cflags --libs libbpf)

.PHONY: all vmlinux check check15 check18 gen18-bpf gen18-loader model test clean
all: $(OBJ) $(OUT)/foedus.skel.h $(OUT)/e3b_exec_enforce_loader_gen14 $(OUT)/objinspect \
     $(GEN15_OBJ) $(OUT)/foedus_gen15.skel.h $(OUT)/foedus_gen15_loader \
     $(GEN18_OBJ) $(OUT)/foedus_gen18.skel.h $(OUT)/foedus_gen18_loader

vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

$(OUT):
	mkdir -p $(OUT)

$(OBJ): $(BPF_SRC) bpf/vmlinux.h | $(OUT)
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Werror -Ibpf -c $< -o $@

$(GEN15_OBJ): $(GEN15_SRC) bpf/vmlinux.h | $(OUT)
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Werror -Ibpf -c $< -o $@

$(GEN18_OBJ): $(GEN18_SRC) bpf/vmlinux.h | $(OUT)
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Werror -Ibpf -c $< -o $@

gen18-bpf: $(GEN18_OBJ) $(OUT)/foedus_gen18.skel.h

$(OUT)/foedus.skel.h: $(OBJ)
	$(BPFTOOL) gen skeleton $< name foedus > $@

$(OUT)/foedus_gen15.skel.h: $(GEN15_OBJ)
	$(BPFTOOL) gen skeleton $< name foedus_gen15 > $@

$(OUT)/foedus_gen18.skel.h: $(GEN18_OBJ)
	$(BPFTOOL) gen skeleton $< name foedus_gen18 > $@

$(OUT)/e3b_exec_enforce_loader_gen14: loader/e3b_exec_enforce_loader.c | $(OUT)
	$(CC) -O2 -g -Wall -Wextra -Werror -o $@ $< $(LIBBPF)

$(OUT)/foedus_gen15_loader: loader/foedus_gen15_loader.c | $(OUT)
	$(CC) -O2 -g -Wall -Wextra -Werror -o $@ $< $(LIBBPF)

$(OUT)/foedus_gen18_loader: loader/foedus_gen18_loader.c | $(OUT)
	$(CC) -O2 -g -Wall -Wextra -Werror -o $@ $< $(LIBBPF)

gen18-loader: $(OUT)/foedus_gen18_loader

$(OUT)/objinspect: tools/objinspect.c | $(OUT)
	$(CC) -O2 -Wall -o $@ $< $(LIBBPF)

check: all
	tools/gen14_offline_check.sh $(OBJ)

check15: all
	tools/gen15_offline_check.sh $(GEN15_OBJ)

check18: gen18-bpf gen18-loader
	tools/gen18_offline_check.sh $(GEN18_OBJ) $(OUT)/foedus_gen18_loader

model:
	tools/gen15_decision_model.sh

test:
	tools/run_selftests.sh

clean:
	rm -rf $(OUT)
