all:
	g++ -std=c++17 -O2 -Wall -Wextra -o login_system login_system.cpp

run:
	./login_system

clean:
	rm -f login_system
