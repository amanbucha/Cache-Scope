#include <iostream>
#include <unordered_map>
#include <atomic>
#include <thread>
#include <chrono>
#include <string>
#include <fcntl.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <linux/perf_event.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <cstring>
#include <csignal>
#include <unordered_set>
#include "cache_profiler.skel.h"

std::atomic<bool> exiting = false;
const int POLL_INTERVAL_MS = 100; 
struct cache_data_t {
    uint64_t start;
    uint64_t end;
    uint8_t ready;  // bool
};

int open_perf_event(int cpu) {
    perf_event_attr attr = {};
    attr.type = PERF_TYPE_HARDWARE;
    attr.config = PERF_COUNT_HW_CACHE_MISSES;
    attr.size = sizeof(attr);
    attr.disabled = 0;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    attr.freq = 0;
    attr.sample_freq = 0;

    return syscall(__NR_perf_event_open, &attr, -1, cpu, -1, 0);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        std::cerr << "Usage: " << argv[0] << " <binary_path> <function_name>\n";
        return 1;
    }

    char *bin_path = argv[1]; // Keep these names in char* for compatibility with eBPF
    char *func_name = argv[2];

    std::signal(SIGINT, [](int) { exiting = true; });
    std::signal(SIGTERM, [](int) { exiting = true; });


    cache_profiler_bpf *skel = cache_profiler_bpf__open();
    cache_profiler_bpf__load(skel);

    // Get number of CPUs and set up perf events for each CPU
    int num_cpus = libbpf_num_possible_cpus();
    int map_fd = bpf_map__fd(skel->maps.perf_events);
    
    for (int cpu = 0; cpu < num_cpus; cpu++) {
        int perf_fd = open_perf_event(cpu);
        if (perf_fd < 0) {
            std::cerr << "Failed to open perf event for CPU " << cpu << ": " << strerror(errno) << "\n";
            continue;
        }
        
        if (bpf_map_update_elem(map_fd, &cpu, &perf_fd, BPF_ANY) < 0) {
            std::cerr << "Failed to update perf event map for CPU " << cpu << ": " << strerror(errno) << "\n";
            close(perf_fd);
            continue;
        }
    }

    bpf_uprobe_opts uprobe_opts = {};
    uprobe_opts.func_name = func_name;
    uprobe_opts.sz = sizeof(bpf_uprobe_opts);

    bpf_uprobe_opts uretprobe_opts = {};
    uretprobe_opts.func_name = func_name;
    uretprobe_opts.retprobe = true;
    uretprobe_opts.sz = sizeof(bpf_uprobe_opts);

    auto entry_link = bpf_program__attach_uprobe_opts(
        skel->progs.entry_handler, 
        -1,     // pid (all processes)
        bin_path, 
        0,      // offset
        &uprobe_opts
    );

    auto exit_link = bpf_program__attach_uprobe_opts(
        skel->progs.exit_handler, 
        -1,
        bin_path, 
        0,
        &uretprobe_opts
    );
    

    // FD of Cache Data Map declared in ebpf program
    int cache_data_fd = bpf_map__fd(skel->maps.cache_data);

    // Poll the cache_data map
    while (!exiting) {
        uint32_t pid = 0;
        uint32_t next_pid;
        cache_data_t value;
        // Iterate through all entries in the cache_data map
        while (bpf_map_get_next_key(cache_data_fd, &pid, &next_pid) == 0 ) {
            if (bpf_map_lookup_elem(cache_data_fd, &next_pid, &value) == 0 && value.ready) {
                std::cout << "PID: " << next_pid << " Cache Misses: " << (value.end - value.start) << std::endl;
                bpf_map_delete_elem(cache_data_fd, &next_pid);
            }
            pid = next_pid;
        }
        
        std::this_thread::sleep_for(std::chrono::milliseconds(POLL_INTERVAL_MS));
    }
    bpf_link__destroy(entry_link);
    bpf_link__destroy(exit_link);
    cache_profiler_bpf__destroy(skel);
    
    return 0;
}