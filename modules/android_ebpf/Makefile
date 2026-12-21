NDK_LLVM ?= /home/pedro/Android/Sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/linux-x86_64/bin
BPF_CLANG ?= $(NDK_LLVM)/clang
HOST_CC ?= gcc
ARCH ?= x86
BUILD_DIR ?= build

BPF_SRCS := bpf/network_uid.bpf.c bpf/file_and_mass.bpf.c bpf/exec_and_priv.bpf.c bpf/binder_ipc.bpf.c
BPF_OBJS := $(patsubst bpf/%.c,$(BUILD_DIR)/%.o,$(BPF_SRCS))

.PHONY: all bpf agent test clean

all: bpf agent

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

bpf: $(BUILD_DIR) $(BPF_OBJS)

$(BUILD_DIR)/%.o: bpf/%.c bpf/common.h bpf/bpf_minimal.h | $(BUILD_DIR)
	$(BPF_CLANG) -O2 -g -Wall -Wextra -Werror -target bpf -D__TARGET_ARCH_$(ARCH) -c $< -o $@

agent: $(BUILD_DIR)/maltrace_android_agent

$(BUILD_DIR)/maltrace_android_agent: agent/maltrace_android_agent.c bpf/common.h ../../virtual_machine/frame_auth.h | $(BUILD_DIR)
	$(HOST_CC) -std=gnu11 -Wall -Wextra -Werror -O2 -I../../virtual_machine -o $@ $< -lcrypto -lpthread

test: $(BUILD_DIR)/maltrace_android_agent
	$(BUILD_DIR)/maltrace_android_agent --self-test

clean:
	rm -rf $(BUILD_DIR)
