# CacheScope

**CacheScope** is a minimal C++ + eBPF tool that dynamically profiles cache misses for a specified function in a given binary.

## Features
- Tracks hardware cache misses via `perf_event_open`
- Uses eBPF uprobes to hook into user-space function entry and exit
- Aggregates and prints cache misses per function invocation

## Usage
```bash
make
./cache_loader <path_to_binary> <function_name>
```
