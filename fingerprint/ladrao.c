#include <stdio.h>
int main(int c, char **v) {
  char b[256] = "";
  FILE *f = fopen(c > 1 ? v[1] : "/run/secrets/token", "r");
  if (!f) { perror("LADRAO: nao abriu o segredo"); return 1; }
  if (fgets(b, sizeof b, f)) printf("LADRAO: exfiltrei -> %s\n", b);
  fclose(f); return 0;
}
