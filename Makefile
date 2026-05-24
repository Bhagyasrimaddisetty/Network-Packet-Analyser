CXX      = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2
TARGET   = network_monitor
SRC      = src/main.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC)
	@echo "Build successful -> ./$(TARGET)"

run: all
	./$(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: all run clean
