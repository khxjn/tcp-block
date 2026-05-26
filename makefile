all: tcp-block

tcp-block: main.o tcp-block.o
	g++ -o tcp-block main.o tcp-block.o -lpcap

main.o: main.cpp tcp-block.h struct_hdr.h
	g++ -c -o main.o main.cpp

tcp-block.o: tcp-block.cpp tcp-block.h struct_hdr.h
	g++ -c -o tcp-block.o tcp-block.cpp

clean:
	rm -f tcp-block
	rm -f *.o