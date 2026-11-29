CLANG ?= clang
MULTIARCH ?= $(shell $(CC) -print-multiarch)
OBJECT = build/exec_count.bpf.o

.PHONY: generate
generate: $(OBJECT)
	../../bin/melocore.rb gen $(OBJECT) --out .

$(OBJECT): src/exec_count.bpf.c
	mkdir -p build
	$(CLANG) -O2 -g -fdebug-compilation-dir=. -target bpfel $(if $(MULTIARCH),-I/usr/include/$(MULTIARCH)) -c $< -o $@
