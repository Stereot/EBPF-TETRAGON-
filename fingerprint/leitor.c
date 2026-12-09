#include <stdio.h>
#include <string.h>
int main(int c, char **v) {
  char b[256] = "";
  FILE *f = fopen(c > 1 ? v[1] : "/run/secrets/token", "r");
  if (!f) { perror("APP: nao abriu o segredo"); return 1; }
  if (fgets(b, sizeof b, f)) printf("APP LEGITIMO: usei o token (%d bytes), sem mostrar\n", (int)strlen(b));
  fclose(f); return 0;
}
