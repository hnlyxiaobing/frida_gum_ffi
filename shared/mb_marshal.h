#ifndef MB_MARSHAL_H
#define MB_MARSHAL_H

/* 共享 marshal ring buffer（E1：被钩线程 → owner 线程）。
 * stub/mb_gum_stub.c 与 real/mb_gum_real.c 共同 include，消除两份复制的漂移风险。
 * 后端特有部分（mb_fill_record / mb_gum_marshal_pending / _dropped / _drain，
 * 因引用 mb_state / mb_ctx / mb_depth 与后端 hook 查找）仍保留在各 .c。
 * 依赖：包含本头前须已定义 MB_CTX_MAX_ARGS、MB_GUM_OK、MB_ERR_BUFFER。
 */
#include <stdint.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

#define MB_MARSHAL_CAPACITY 256
#define MB_MARSHAL_SRC_HOOK 1

/* 队列项：被钩线程观测到的一次调用上下文（浅拷贝，无任何 MoonBit 指针）。 */
struct mb_marshal_record {
  uint64_t hook_id;
  uint8_t point;
  uint8_t source; /* MB_MARSHAL_SRC_HOOK / MB_MARSHAL_SRC_GLUE */
  int32_t depth;
  uint64_t thread_id;
  uint64_t fn_addr;
  int32_t argc;
  uint64_t args[MB_CTX_MAX_ARGS];
  uint8_t has_ret;
  uint64_t ret;
};

static struct mb_marshal_record mb_marshal_q[MB_MARSHAL_CAPACITY];
static int32_t mb_marshal_head = 0;
static int32_t mb_marshal_tail = 0;
static int32_t mb_marshal_count = 0;
static int32_t mb_marshal_dropped = 0;

/* 队列互斥（被钩线程入队 / owner 线程出队）。 */
#ifdef _WIN32
static SRWLOCK mb_marshal_lock = SRWLOCK_INIT;
#define MB_MARSHAL_LOCK() AcquireSRWLockExclusive(&mb_marshal_lock)
#define MB_MARSHAL_UNLOCK() ReleaseSRWLockExclusive(&mb_marshal_lock)
#else
static pthread_mutex_t mb_marshal_lock = PTHREAD_MUTEX_INITIALIZER;
#define MB_MARSHAL_LOCK() pthread_mutex_lock(&mb_marshal_lock)
#define MB_MARSHAL_UNLOCK() pthread_mutex_unlock(&mb_marshal_lock)
#endif

/* 入队：队列满则事件丢弃并计数，绝不阻塞被钩线程。
 * 返回 MB_GUM_OK；满则返回 MB_ERR_BUFFER。 */
static inline int32_t mb_marshal_enqueue(const struct mb_marshal_record *r) {
  MB_MARSHAL_LOCK();
  if (mb_marshal_count >= MB_MARSHAL_CAPACITY) {
    mb_marshal_dropped++; /* 队列满：事件丢弃并计数，绝不阻塞被钩线程 */
    MB_MARSHAL_UNLOCK();
    return MB_ERR_BUFFER;
  }
  mb_marshal_q[mb_marshal_tail] = *r;
  mb_marshal_tail = (mb_marshal_tail + 1) % MB_MARSHAL_CAPACITY;
  mb_marshal_count++;
  MB_MARSHAL_UNLOCK();
  return MB_GUM_OK;
}

/* 出队：1 = 出队一条，0 = 队列空。 */
static inline int32_t mb_marshal_dequeue(struct mb_marshal_record *r) {
  MB_MARSHAL_LOCK();
  if (mb_marshal_count == 0) {
    MB_MARSHAL_UNLOCK();
    return 0;
  }
  *r = mb_marshal_q[mb_marshal_head];
  mb_marshal_head = (mb_marshal_head + 1) % MB_MARSHAL_CAPACITY;
  mb_marshal_count--;
  MB_MARSHAL_UNLOCK();
  return 1;
}

/* 清空队列（关闭/重置时丢弃未派发事件；调用方须持锁或在单线程点调用）。 */
static inline void mb_marshal_clear_locked(void) {
  mb_marshal_head = 0;
  mb_marshal_tail = 0;
  mb_marshal_count = 0;
}

#endif /* MB_MARSHAL_H */
