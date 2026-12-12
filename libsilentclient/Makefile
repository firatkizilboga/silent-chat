CXX      ?= g++
CC       ?= gcc
AR       ?= ar
CXXFLAGS := -std=c++17 -O2 -fPIC -Wall -Wextra -Wpedantic -Werror \
            -fvisibility=hidden -fvisibility-inlines-hidden -fstack-protector-strong \
            -DSILENTCLIENT_BUILDING -Iinclude -I../libsilent/include
LDFLAGS  := -L../libsilent/build -Wl,-rpath,'$$ORIGIN/../../libsilent/build'
LIBS     := -lsilent -lssl -lcrypto

BUILD    := build
SRCS     := src/sc_vault.cpp src/sc_client.cpp src/sc_http_posix.cpp
OBJS     := $(patsubst src/%.cpp,$(BUILD)/%.o,$(SRCS))

.PHONY: all test clean

all: $(BUILD)/libsilentclient.so $(BUILD)/libsilentclient.a

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.cpp include/silent_client.h src/sc_codec.hpp src/sc_json.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/libsilentclient.so: $(OBJS)
	$(CXX) -shared $(OBJS) $(LDFLAGS) $(LIBS) -o $@

$(BUILD)/libsilentclient.a: $(OBJS)
	$(AR) rcs $@ $(OBJS)

$(BUILD)/test_silentclient: tests/test_client.cpp $(BUILD)/libsilentclient.so
	$(CXX) -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -I../libsilent/include \
		tests/test_client.cpp -L$(BUILD) -L../libsilent/build \
		-Wl,-rpath,'$$ORIGIN' -Wl,-rpath,'$$ORIGIN/../../libsilent/build' \
		-lsilentclient -lsilent -lssl -lcrypto -o $@

test: $(BUILD)/test_silentclient
	./$(BUILD)/test_silentclient
	python3 tests/test_ctypes.py

clean:
	rm -rf $(BUILD)
