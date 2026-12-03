POLICY := niralis
SELINUX_DEVEL ?= /usr/share/selinux/devel/Makefile
.PHONY: all clean

all: $(POLICY).pp

$(POLICY).pp: $(POLICY).te $(POLICY).fc
	$(MAKE) -f $(SELINUX_DEVEL) $@

# Explicit, non-installed experimental policy build; not part of all.
niralis_i1c_probe.pp: niralis_i1c_probe.te niralis_i1c_probe.fc
	$(MAKE) -f $(SELINUX_DEVEL) $@

clean:
	rm -f $(POLICY).pp $(POLICY).mod $(POLICY).tmp niralis_i1c_probe.pp niralis_i1c_probe.mod niralis_i1c_probe.tmp
