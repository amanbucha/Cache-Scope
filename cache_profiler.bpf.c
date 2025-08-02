#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct cache_data_t {
    u64 start;
    u64 end;
    u8 ready;  // 0 = in progress, 1 = done
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u32);  // PID
    __type(value, struct cache_data_t);  // Cache data
    __uint(max_entries, 1024);
} cache_data SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} perf_events SEC(".maps");

SEC("uprobe")
int entry_handler(struct pt_regs *ctx) {
    bpf_printk("uprobe triggered");
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 cpu = bpf_get_smp_processor_id();
    
    u64 miss = bpf_perf_event_read(&perf_events, cpu);
    if ((s64)miss < 0) return 0;

    struct cache_data_t data = {
        .start = miss,
        .end = 0,
        .ready = 0,  // Mark as in progress
    };
    // Store starting cache miss count
    bpf_map_update_elem(&cache_data, &pid, &data, BPF_ANY);
    bpf_printk("cache_data updated for PID: %u, start: %llu", pid, data.start);
    return 0;
}

SEC("uretprobe")
int exit_handler(struct pt_regs *ctx) {
    bpf_printk("uretprobe triggered");
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 cpu = bpf_get_smp_processor_id();
    
    struct cache_data_t *data = bpf_map_lookup_elem(&cache_data, &pid);
    if (!data) return 0;
    struct cache_data_t updated = *data;

    u64 end = bpf_perf_event_read(&perf_events, cpu);
    if ((s64)end < 0) return 0;

    updated.end = end;
    updated.ready = 1;

    u64 cache_misses = end - updated.start;
    bpf_printk("cache_misses: %llu", cache_misses);
    bpf_map_update_elem(&cache_data, &pid, &updated, BPF_ANY);


    // Update the same map with the final result
    return 0;
}