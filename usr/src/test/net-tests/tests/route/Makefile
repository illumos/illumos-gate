#
# This file and its contents are supplied under the terms of the
# Common Development and Distribution License ("CDDL"), version 1.0.
# You may only use this file in accordance with the terms of version
# 1.0 of the CDDL.
#
# A full copy of the text of the CDDL should have accompanied this
# source.  A copy of the CDDL is also available via the Internet at
# http://www.illumos.org/license/CDDL.
#

#
# Copyright 2026 Oxide Computer Company
#

PROGS = mibsrc
SCRIPTS = setsrc

ROOTOPTPKG = $(ROOT)/opt/net-tests
TESTDIR = $(ROOTOPTPKG)/tests/route
CMDS = $(PROGS:%=$(TESTDIR)/%) $(SCRIPTS:%=$(TESTDIR)/%)

include $(SRC)/cmd/Makefile.cmd
include $(SRC)/cmd/Makefile.cmd.64
include $(SRC)/cmd/Makefile.ctf

CSTD = $(CSTD_GNU17)
CTF_MODE = link
LDLIBS += -lsocket
FILEMODE = 0555

.KEEP_STATE:

all: $(PROGS)

install: $(CMDS)

clean:
	$(RM) *.o

clobber: clean
	$(RM) $(PROGS)

$(CMDS): $(PROGS) $(TESTDIR)

$(TESTDIR):
	$(INS.dir)

$(TESTDIR)/%: %
	$(INS.file)

$(TESTDIR)/%: %.ksh
	$(INS.rename)
