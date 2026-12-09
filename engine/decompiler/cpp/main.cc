#include <iostream>

#include "worker.hh"

int main(int argc, char **argv) {
  std::ios::sync_with_stdio(false);
  std::cin.tie(nullptr);

  if (argc < 3) {
    std::cerr << "usage: reve-decompile-worker <sleigh_home> <arch_id>\n";
    return 2;
  }

  reve::DecompileWorker worker(argv[1], argv[2]);
  return worker.run();
}
