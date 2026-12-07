# Morpheus v2 — Cross-compile from Linux
# Requires: x86_64-w64-mingw32-gcc, zlib (mingw-w64)
#
# Install on Debian/Ubuntu:
#   apt install gcc-mingw-w64-x86-64 libz-mingw-w64-dev
#
# Build:   make
# Clean:   make clean

CC      = x86_64-w64-mingw32-gcc
CFLAGS  = -O2 -s -Wall -Wextra -DUNICODE -D_UNICODE
LDFLAGS = -static -lz -lws2_32 -ldbghelp -lm -lsecur32
TARGET  = morpheus.exe
SRC     = morpheus.c

$(TARGET): $(SRC) byovd.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: clean
