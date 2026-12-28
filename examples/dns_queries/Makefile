PROGRAM = dns_queries
include ../bpf.mk
$(OBJECT): ../ip_packet.h

.PHONY: fluxpinel
fluxpinel: generate
	"$(MELOCORE)" init --fluxpinel build/$(PROGRAM)
	"$(MELOCORE)" gen $(OBJECT) --out build/$(PROGRAM)
	cd build/$(PROGRAM) && xpin build --executables
