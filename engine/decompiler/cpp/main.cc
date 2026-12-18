#include <csignal>
#include <cstdlib>
#include <iostream>

#include "worker.hh"

int main(int argc, char **argv) {
  std::ios::sync_with_stdio(false);
  std::cin.tie(nullptr);

  if (argc < 4) {
    std::cerr << "usage: reve-decompile-worker <sleigh_home> <arch_id> <budget_seconds>\n";
    return 2;
  }
  // An ignored SIGALRM is inherited across exec and would disable the decompile budget.
  std::signal(SIGALRM, SIG_DFL);

  reve::DecompileWorker worker(argv[1], argv[2],
                               static_cast<unsigned>(std::strtoul(argv[3], nullptr, 10)));
  return worker.run();
}
