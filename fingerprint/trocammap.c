#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
int main(int c, char **v) { /* uso: trocammap origem destino (mesmo tamanho) */
  int s = open(v[1], O_RDONLY), d = open(v[2], O_RDWR); struct stat st;
  if (s < 0 || d < 0) { perror("trocammap: open"); return 1; }
  fstat(s, &st);
  char *ps = mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, s, 0);
  char *pd = mmap(0, st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, d, 0);
  if (ps == MAP_FAILED || pd == MAP_FAILED) { perror("trocammap: mmap"); return 1; }
  memcpy(pd, ps, st.st_size); msync(pd, st.st_size, MS_SYNC);
  printf("trocammap: %ld bytes copiados por mmap\n", (long)st.st_size); return 0;
}
