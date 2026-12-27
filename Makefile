ifndef TARGET_COMPILE
  ifneq ($(shell which aarch64-none-elf-gcc 2>/dev/null),)
    TARGET_COMPILE := aarch64-none-elf-
  else ifneq ($(shell which aarch64-elf-gcc 2>/dev/null),)
    TARGET_COMPILE := aarch64-elf-
  else
    TARGET_COMPILE := aarch64-linux-gnu-
  endif
endif

ifndef KP_DIR
  ifneq ($(wildcard ./KernelPatch/kernel/include/kpmodule.h),)
    KP_DIR := ./KernelPatch
  else ifneq ($(wildcard ../kpm-tun-hide/KernelPatch/kernel/include/kpmodule.h),)
    KP_DIR := ../kpm-tun-hide/KernelPatch
  else
    KP_DIR := $(HOME)/KernelPatch
  endif
endif

CC = $(TARGET_COMPILE)gcc
CFLAGS += -std=gnu11 -O2 -Wall -Wextra -Wno-unused-parameter
CFLAGS += -fno-builtin -fno-tree-loop-distribute-patterns -mno-outline-atomics
CFLAGS += -fno-pic -fno-PIC -fno-pie -fno-stack-protector
CFLAGS += -fno-asynchronous-unwind-tables -fno-unwind-tables

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

objs := nethide.o

all: nethide.kpm

nethide.kpm: $(objs)
	$(CC) -r -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

.PHONY: clean
clean:
	rm -rf *.kpm *.o
