TARGET ?= vozduh

CC = clang
PKG_CONFIG ?= pkg-config
CPPFLAGS += $(shell $(PKG_CONFIG) --cflags libcrypto)
CFLAGS ?= -O2 -Wall
LDLIBS += $(shell $(PKG_CONFIG) --libs libcrypto)

.PHONY: all clean

all: $(TARGET)

$(TARGET): main.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< $(LDLIBS) -o $@

clean:
	$(RM) $(TARGET)
