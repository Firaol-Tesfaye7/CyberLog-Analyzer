CC ?= gcc
FLEX ?= flex

build/cyberlex: lexer.l
	mkdir -p build
	$(FLEX) -o build/lex.yy.c lexer.l
	$(CC) -std=c11 -D_POSIX_C_SOURCE=200809L -O2 -Wall -o $@ build/lex.yy.c

test: build/cyberlex
	python3 -m pytest ../backend/tests

clean:
	rm -rf build
