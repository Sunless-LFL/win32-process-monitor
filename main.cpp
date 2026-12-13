#include "headers.h"
#include <iostream>

int main(int argc, char** argv) {
    Snapshot previous;
    if (!pollProcesses(previous, true)) {
        std::cerr << "Initial snapshot failed\n";
        return 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--once") return 0;
    for (;;) {
        Sleep(2000);
        if (!pollProcesses(previous, false)) std::cerr << "Snapshot failed, retrying\n";
    }
}
