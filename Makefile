# FOEDUS P3.1E3 exec-enforce against gen14 Valinor (6.12.111-valinor).
# Offline only: nothing here loads BPF, attaches LSM hooks, or touches /sys/fs/bpf.
CLANG    ?= clang
BPFTOOL  ?= /usr/sbin/bpftool
OUT      ?= build-art
BPF_SRC  := bpf/arda_physical_lsm.foedus-exec-enforce.c
OBJ      := $(OUT)/arda_physical_lsm.foedus-exec-enforce.o
LIBBPF   := $(shell pkg-config --cflags --libs libbpf)

.PHONY: all vmlinux check test clean
all: $(OBJ) $(OUT)/foedus.skel.h $(OUT)/e3b_exec_enforce_loader_gen14 $(OUT)/objinspect

vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

$(OUT):
	mkdir -p $(OUT)

$(OBJ): $(BPF_SRC) bpf/vmlinux.h | $(OUT)
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Werror -Ibpf -c $< -o $@

$(OUT)/foedus.skel.h: $(OBJ)
	$(BPFTOOL) gen skeleton $< name foedus > $@

$(OUT)/e3b_exec_enforce_loader_gen14: loader/e3b_exec_enforce_loader.c | $(OUT)
	$(CC) -O2 -g -Wall -Wextra -Werror -o $@ $< $(LIBBPF)

$(OUT)/objinspect: tools/objinspect.c | $(OUT)
	$(CC) -O2 -Wall -o $@ $< $(LIBBPF)

check: all
	tools/gen14_offline_check.sh $(OBJ)

test:
	tools/run_selftests.sh

clean:
	rm -rf $(OUT)
