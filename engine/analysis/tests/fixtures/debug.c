/* Source of the sample-debug fixture, which names its functions in debug information only. */
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>

struct point {
  int x, y;
  long tag;
  double weight;
};
typedef struct point point_t;
typedef unsigned int flags_t;
enum color { RED, GREEN };

__attribute__((noinline)) long shift(struct point *self, const flags_t flags, enum color color) {
  self->x += flags;
  return self->tag + color;
}

__attribute__((noinline)) double scale(const point_t *from, double by, size_t times) {
  return from->weight * by * times;
}

__attribute__((noinline)) long by_value(struct point whole, int extra) {
  return whole.x + whole.tag + extra;
}

__attribute__((noinline)) int log_line(const char *format, ...) {
  va_list args;
  va_start(args, format);
  int written = vprintf(format, args);
  va_end(args);
  return written;
}

int main(int argc, char **argv) {
  struct point here = {argc, 2, 3, 0.5};
  long moved = shift(&here, argc, GREEN);
  return log_line("%s %ld %f %ld\n", argv[0], moved, scale(&here, 2, argc), by_value(here, argc));
}
