CC      ?= gcc
AR      ?= ar
CFLAGS  ?= -std=c99 -O2 -Wall -Wextra -Werror -pedantic -mgeneral-regs-only

LIB       = libikey.a
CLI       = ikey
EMAC_CLI  = emac
TEST_IKEY = test_ikey
TEST_EMAC = test_emac
DEMO      = examples/demo_api
OBJS      = ikey.o ihash.o ikey_tan.o ikey_lwe.o ikey_code.o ikey_pq.o ikey_util.o emac.o emac_pq.o

.PHONY: all test demo check-no-fpu clean

all: $(LIB) $(CLI) $(EMAC_CLI) $(TEST_IKEY) $(TEST_EMAC)

ikey.o: ikey.c ikey.h
	$(CC) $(CFLAGS) -c ikey.c -o ikey.o

ihash.o: ihash.c ihash.h ikey.h
	$(CC) $(CFLAGS) -c ihash.c -o ihash.o

ikey_tan.o: ikey_tan.c ikey_tan.h ikey.h
	$(CC) $(CFLAGS) -c ikey_tan.c -o ikey_tan.o

ikey_lwe.o: ikey_lwe.c ikey_lwe.h ihash.h ikey.h
	$(CC) $(CFLAGS) -c ikey_lwe.c -o ikey_lwe.o

ikey_code.o: ikey_code.c ikey_code.h ihash.h ikey.h
	$(CC) $(CFLAGS) -c ikey_code.c -o ikey_code.o

ikey_pq.o: ikey_pq.c ikey_pq.h ikey_tan.h ikey_lwe.h ikey_code.h ihash.h ikey.h
	$(CC) $(CFLAGS) -c ikey_pq.c -o ikey_pq.o

ikey_util.o: ikey_util.c ikey_util.h ihash.h ikey.h
	$(CC) $(CFLAGS) -c ikey_util.c -o ikey_util.o

emac.o: emac.c emac.h ihash.h ikey.h ikey_tan.h
	$(CC) $(CFLAGS) -c emac.c -o emac.o

emac_pq.o: emac_pq.c emac.h ihash.h ikey.h
	$(CC) $(CFLAGS) -c emac_pq.c -o emac_pq.o

$(LIB): $(OBJS)
	$(AR) rcs $(LIB) $(OBJS)

$(CLI): ikey_cli.c $(LIB) ikey.h ihash.h ikey_tan.h ikey_lwe.h ikey_code.h ikey_pq.h ikey_util.h emac.h
	$(CC) $(CFLAGS) ikey_cli.c $(LIB) -o $(CLI)

$(EMAC_CLI): emac_cli.c $(LIB) emac.h
	$(CC) $(CFLAGS) emac_cli.c $(LIB) -o $(EMAC_CLI)

$(TEST_IKEY): test_ikey.c $(LIB) ikey.h ihash.h ikey_tan.h ikey_lwe.h ikey_code.h ikey_pq.h ikey_util.h
	$(CC) $(CFLAGS) test_ikey.c $(LIB) -o $(TEST_IKEY)

$(TEST_EMAC): test_emac.c $(LIB) emac.h ikey.h
	$(CC) $(CFLAGS) test_emac.c $(LIB) -o $(TEST_EMAC)

$(DEMO): examples/demo_api.c $(LIB)
	$(CC) $(CFLAGS) examples/demo_api.c $(LIB) -o $(DEMO)

demo: $(DEMO)
	./$(DEMO)

test: $(TEST_IKEY) $(TEST_EMAC) $(CLI) $(EMAC_CLI)
	./$(TEST_IKEY)
	./$(TEST_EMAC)

check-no-fpu: $(OBJS)
	@if objdump -d $(OBJS) | grep -E 'xmm|ymm|zmm|st\(|fld|fst|addss|addsd|mulss|mulsd' >/dev/null; then \
		echo "ERROR: Floating-point/SIMD instructions detected in object files!"; \
		exit 1; \
	else \
		echo "VERIFIED: Zero floating-point or SIMD registers in $(OBJS) (pure 32-bit integer instructions)."; \
	fi

clean:
	rm -f *.o $(LIB) $(CLI) $(EMAC_CLI) $(TEST_IKEY) $(TEST_EMAC) $(DEMO)
