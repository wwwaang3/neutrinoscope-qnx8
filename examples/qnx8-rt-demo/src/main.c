/*
 * NeutrinoScope QNX Neutrino 8.0 Real-Time IPC & Trace Demo
 *
 * Demonstrates:
 *  - Native QNX synchronous IPC (ChannelCreate_r / ConnectAttach / MsgSend / MsgReceive / MsgReply)
 *  - Sporadic real-time scheduling (SCHED_SPORADIC) vs priority-inheritance mutexes (PTHREAD_PRIO_INHERIT)
 *  - Kernel instrumentation hooks via <sys/trace.h> (TraceEvent) for tracelogger .kev analysis
 *
 * Cross-compile with QNX SDP 8.0:
 *   source $QNX_SDP_ROOT/qnxsdp-env.sh
 *   qcc -Vgcc_ntoaarch64le -O2 -Wall -D_QNX_SOURCE -o qnx8_rt_demo src/main.c
 */

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/trace.h>
#include <unistd.h>

#define MSG_TYPE_CONTROL_STEP 0x101U
#define USER_EVENT_CTRL_START 1U
#define USER_EVENT_CTRL_DONE  2U

typedef struct {
    uint32_t seq;
    uint64_t timestamp_cycles;
    int32_t  target_torque_mNm;
} control_msg_t;

typedef struct {
    uint32_t seq;
    int32_t  status;
    uint64_t server_cycles;
} control_reply_t;

typedef struct {
    int chid;
    pthread_mutex_t shared_bus_lock;
} demo_ctx_t;

static void init_prio_inherit_mutex(pthread_mutex_t *mtx) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    /* Prevent L/M/H priority inversion caught by `neutrinoscope kev-analyze`. */
    pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(mtx, &attr);
    pthread_mutexattr_destroy(&attr);
}

static void *actuator_server_thread(void *arg) {
    demo_ctx_t *ctx = (demo_ctx_t *)arg;
    control_msg_t msg;
    control_reply_t reply;

    for (int i = 0; i < 64; i++) {
        int rcvid = MsgReceive(ctx->chid, &msg, sizeof(msg), NULL);
        if (rcvid == -1) {
            perror("MsgReceive");
            break;
        }
        pthread_mutex_lock(&ctx->shared_bus_lock);
        reply.seq = msg.seq;
        reply.status = 0;
        reply.server_cycles = ClockCycles();
        pthread_mutex_unlock(&ctx->shared_bus_lock);

        if (MsgReply(rcvid, EOK, &reply, sizeof(reply)) == -1) {
            perror("MsgReply");
        }
    }
    return NULL;
}

static void *control_client_thread(void *arg) {
    demo_ctx_t *ctx = (demo_ctx_t *)arg;
    int coid = ConnectAttach(0, 0, ctx->chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) {
        perror("ConnectAttach");
        return NULL;
    }

    /* Configure SCHED_SPORADIC budget on QNX 8.0 real-time worker. */
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = 48;
    sp.sched_ss_low_priority = 18;
    sp.sched_ss_max_repl = 4;
    sp.sched_ss_repl_period.tv_sec = 0;
    sp.sched_ss_repl_period.tv_nsec = 10000000L; /* 10 ms */
    sp.sched_ss_init_budget.tv_sec = 0;
    sp.sched_ss_init_budget.tv_nsec = 1500000L;  /* 1.5 ms */
    if (pthread_setschedparam(pthread_self(), SCHED_SPORADIC, &sp) != EOK) {
        fprintf(stderr, "Note: SCHED_SPORADIC requires appropriate privilege/ability\n");
    }

    for (uint32_t seq = 1; seq <= 64; seq++) {
        control_msg_t msg = {
            .seq = seq,
            .timestamp_cycles = ClockCycles(),
            .target_torque_mNm = (int32_t)(seq * 12),
        };
        control_reply_t reply = {0};

        TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, USER_EVENT_CTRL_START, "ctrl_step_send");
        if (MsgSend(coid, &msg, sizeof(msg), &reply, sizeof(reply)) == -1) {
            perror("MsgSend");
            break;
        }
        TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, USER_EVENT_CTRL_DONE, "ctrl_step_reply");
        usleep(1000);
    }

    ConnectDetach(coid);
    return NULL;
}

int main(void) {
    demo_ctx_t ctx;
    ctx.chid = ChannelCreate_r(_NTO_CHF_DISCONNECT);
    if (ctx.chid < 0) {
        fprintf(stderr, "ChannelCreate_r failed: %s\n", strerror(-ctx.chid));
        return EXIT_FAILURE;
    }
    init_prio_inherit_mutex(&ctx.shared_bus_lock);

    pthread_t srv_tid, cli_tid;
    if (pthread_create(&srv_tid, NULL, actuator_server_thread, &ctx) != EOK) {
        perror("pthread_create server");
        return EXIT_FAILURE;
    }
    if (pthread_create(&cli_tid, NULL, control_client_thread, &ctx) != EOK) {
        perror("pthread_create client");
        return EXIT_FAILURE;
    }

    pthread_join(cli_tid, NULL);
    pthread_join(srv_tid, NULL);

    pthread_mutex_destroy(&ctx.shared_bus_lock);
    ChannelDestroy(ctx.chid);
    return EXIT_SUCCESS;
}
