/* Source of the ELF fixtures in this directory. Rebuild them with ./build.sh. */
#include <stdio.h>
#include <stdlib.h>

static int started;

__attribute__((constructor)) static void on_load(void) { started = 1; }

__attribute__((noinline)) static int twice(int x) { return x * 2; }
__attribute__((noinline)) static int negate(int x) { return -x; }
__attribute__((noinline)) static int square(int x) { return x * x; }

typedef int (*unary)(int);
static const unary table[] = {twice, negate, square};

__attribute__((noinline)) static int mix(int code, int x) {
  switch (code) {
  case 0: return x + 1;
  case 1: return x * 3;
  case 2: return x - 7;
  case 3: return x ^ 0x55;
  case 4: return x << 2;
  case 5: return -x;
  case 6: return x / 3;
  default: return 0;
  }
}

__attribute__((noinline, noreturn)) static void fail(const char *why) {
  fputs(why, stderr);
  abort();
}

int main(int argc, char **argv) {
  if (!started) fail("constructor did not run\n");
  int value = table[(unsigned)argc % 3](argc);
  printf("%d %d %s\n", mix(argc, value), value, argv[0]);
  return 0;
}
