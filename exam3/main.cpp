#include "common.h"

// #define USE_EXP3   // 取消注释运行实验3
// #define USE_EXP4   // 取消注释运行实验4
#define USE_EXP5 

pcap_t* g_handle = nullptr;
bool g_running = true;

#ifdef USE_EXP3
#include "exp3.h"
int main() {
    return run_experiment3();
}
#endif

#ifdef USE_EXP4
#include "exp4.h"
int main() {
    return run_experiment4();
}
#endif

#ifdef USE_EXP5
#include "exp5.h"
int main() {
    return run_experiment5();
}
#endif