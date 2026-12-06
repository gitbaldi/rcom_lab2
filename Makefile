CC = gcc
CFLAGS = -Wall

download: download.c
	$(CC) $(CFLAGS) -o download download.c

clean:
	rm -f download
