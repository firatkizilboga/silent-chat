# Host verification Makefile for iOS 6 C/C++ components (sc_ios_bridge + silentchatd).
# For the actual armv7 iOS 6 .deb build, run scripts/build-ios6.sh.

CXX      ?= g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror -Isrc -I../libsilentclient/include
BUILD    := build/host

.PHONY: all test clean

all: $(BUILD)/silentchatd $(BUILD)/test_ios_bridge

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/sc_ios_bridge.o: src/sc_ios_bridge.cpp src/sc_ios_bridge.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c src/sc_ios_bridge.cpp -o $@

$(BUILD)/silentchatd: daemon/silentchatd.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) daemon/silentchatd.cpp -lssl -lcrypto -o $@

$(BUILD)/test_ios_bridge: tests/test_bridge.cpp $(BUILD)/sc_ios_bridge.o ../libsilentclient/build/libsilentclient.so | $(BUILD)
	$(CXX) $(CXXFLAGS) tests/test_bridge.cpp $(BUILD)/sc_ios_bridge.o \
		-L../libsilentclient/build -L../libsilent/build \
		-Wl,-rpath,'$$ORIGIN/../../../libsilentclient/build' \
		-Wl,-rpath,'$$ORIGIN/../../../libsilent/build' \
		-lsilentclient -lsilent -lssl -lcrypto -pthread -o $@

test: all
	./$(BUILD)/test_ios_bridge

clean:
	rm -rf build
