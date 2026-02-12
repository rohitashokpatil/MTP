#include <qemu-plugin.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdint.h>
#include <errno.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

typedef struct {
    uint64_t from_pc;
    uint64_t to_pc;
} Edge;

static int pipe_fd = -1;

// Execution Callback: Writes the edge to the pipe
static void vcpu_tb_exec(unsigned int cpu_index, void *userdata) {
    uint64_t current_pc = (uint64_t)userdata;
    static __thread uint64_t last_pc = 0;

    if (last_pc != 0) {
        Edge e = { .from_pc = last_pc, .to_pc = current_pc };
        if (pipe_fd > 0) {
            // Write the 16-byte edge to the pipe
            if (write(pipe_fd, &e, sizeof(Edge)) < 0) {
                // Ignore errors (e.g., pipe full) to keep fuzzer speed up
            }
        }
    }
    last_pc = current_pc;
}

static void vcpu_tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    uint64_t pc = qemu_plugin_tb_vaddr(tb);
    qemu_plugin_register_vcpu_tb_exec_cb(tb, vcpu_tb_exec, QEMU_PLUGIN_CB_NO_REGS, (void *)pc);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                                           int argc, char **argv) {
    const char *pipe_path = "/tmp/qemu_trace_pipe";

    // Open with O_NONBLOCK to prevent QEMU from hanging on startup
    pipe_fd = open(pipe_path, O_WRONLY | O_NONBLOCK);

    if (pipe_fd < 0) {
        fprintf(stderr, "Plugin: Pipe not ready (%s). Running without trace.\n", strerror(errno));
    } else {
        // Switch back to BLOCKING mode for stable data transfer during the run
        int flags = fcntl(pipe_fd, F_GETFL, 0);
        fcntl(pipe_fd, F_SETFL, flags & ~O_NONBLOCK);
        fprintf(stderr, "Plugin: Connected to ingestor.\n");
    }

    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans);
    return 0;
}
