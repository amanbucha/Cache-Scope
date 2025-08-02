#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

const int CACHE_LINE_SIZE = 64; // Typical cache line size in bytes
const size_t ARRAY_SIZE = 1024 * 1024; // 1 million integers
const int ACCESS_ITERATIONS = 1;

// Prevent inlining with __attribute__((noinline))
// This is important to ensure the function is visible to uretprobe
// and to avoid optimizations that might remove the function call.
__attribute__((noinline))
void cache_intensive_function() {
    const int size = ARRAY_SIZE;
    int *array = malloc(size * sizeof(int)); // 4 MB allocation
    
    // Access memory in a pattern that causes cache misses
    for (int i = 0; i < ACCESS_ITERATIONS; i++) {
        for (int j = 0; j < size; j += CACHE_LINE_SIZE/sizeof(int)) { // Jump by cache line size
            array[j] = i * j;
        }
    }
    
    printf("Cache intensive function completed\n");
    free(array);
    
    // Add a small delay to ensure uretprobe has time to trigger
    usleep(1000);
}

int main() {
    printf("Starting test program (PID: %d)\n", getpid());
    
    for (int i = 0; i < 5; i++) {
        printf("Iteration %d\n", i + 1);
        cache_intensive_function();
        sleep(1);
    }
    
    printf("Test program finished\n");
    return 0;
}