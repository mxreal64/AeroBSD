CXX ?= g++
CXXFLAGS = -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -g

TARGETS = ring_entry_fuzz manifest_fuzz elf_fuzz

all: $(TARGETS)

ring_entry_fuzz: ring_entry_fuzz.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

manifest_fuzz: manifest_fuzz.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

elf_fuzz: elf_fuzz.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

test: all
	./ring_entry_fuzz
	./manifest_fuzz
	./elf_fuzz
	@echo "All fuzz targets passed with ASan + UBSan."

clean:
	rm -f $(TARGETS)

.PHONY: all test clean
