CLANG ?= clang
MULTIARCH ?= $(shell $(CC) -print-multiarch)
MELOCORE ?= ../../build/bin/melocore
OBJECT = build/$(PROGRAM).bpf.o

.PHONY: generate
generate: $(OBJECT)
ifeq ($(MELOCORE),../../build/bin/melocore)
	cd ../.. && spin build
endif
	"$(MELOCORE)" gen $(OBJECT) --out .

$(OBJECT): src/$(PROGRAM).bpf.c
	mkdir -p build
	$(CLANG) -O2 -g -fdebug-compilation-dir=. -target bpfel $(if $(MULTIARCH),-I/usr/include/$(MULTIARCH)) -c $< -o $@
