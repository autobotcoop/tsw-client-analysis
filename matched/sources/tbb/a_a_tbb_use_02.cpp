// flags: /GS /EHa /D__TBB_LIB_NAME=tbb.lib /DDO_ITT_NOTIFY /DUSE_WINTHREAD /D_CRT_SECURE_NO_DEPRECATE /D__TBB_NO_IMPLICIT_LINKAGE=1 /D_WIN32_WINNT=0x0501 /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\build\vsproject /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\src /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\src\rml\include /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\include /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\src\tbb /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\src\rml\client /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\src\old
// Uses the parts of TBB that the game uses, so that the linker keeps them.
#pragma comment(lib, "C:/TSW_Analysis/next_batch/match_libraries_final_1/asm/tbbasm.lib")
#include "tbb/task_scheduler_init.h"
#include "tbb/task_scheduler_observer.h"
#include "tbb/parallel_for.h"
#include "tbb/parallel_do.h"
#include "tbb/task.h"
#include "tbb/concurrent_queue.h"
#include "tbb/enumerable_thread_specific.h"
#include "tbb/tbb_exception.h"
#include <stdio.h>
#include <vector>
static volatile long total;
// Watches the threads, as a class of the game does.
struct Observer : tbb::task_scheduler_observer {
  tbb::enumerable_thread_specific<bool> flag;
  Observer() : flag(false) {}
  void on_scheduler_entry(bool worker) { flag.local() = worker; }
  void on_scheduler_exit(bool) { flag.local() = false; }
};
// Adds its number to the sum.
struct Job : tbb::task {
  int amount;
  Job(int number) : amount(number) {}
  tbb::task* execute() {
    _InterlockedExchangeAdd(&total, amount);
    return 0;
  }
};
// Counts the numbers of a range.
struct Body {
  void operator()(const tbb::blocked_range<unsigned>& range) const {
    for (unsigned i = range.begin(); i != range.end(); ++i) _InterlockedIncrement(&total);
  }
};
// Hands on every number less one.
struct Each {
  void operator()(int number, tbb::parallel_do_feeder<int>& feeder) const {
    if (number > 0) feeder.add(number - 1);
  }
};
// Uses the scheduler, the loops and the queue once.
static int run_tbb(int argc) {
  tbb::task_scheduler_init init(tbb::task_scheduler_init::default_num_threads() / 2);
  Observer observer;
  observer.observe(true);
  tbb::empty_task* root = new (tbb::task::allocate_root()) tbb::empty_task;
  root->set_ref_count(1);
  for (int i = 0; i < argc * 8; ++i)
    tbb::task::spawn(*new (root->allocate_additional_child_of(*root)) Job(i));
  tbb::task::enqueue(*new (tbb::task::allocate_root()) Job(1));
  root->wait_for_all();
  root->destroy(*root);
  tbb::parallel_for(tbb::blocked_range<unsigned>(0, argc * 1000), Body());
  std::vector<int> list(argc, 3);
  tbb::parallel_do(list.begin(), list.end(), Each());
  tbb::concurrent_queue<int> queue;
  queue.push(argc);
  int value = 0;
  queue.try_pop(value);
  observer.observe(false);
  printf("%ld %d\n", total, value);
  return 0;
}

extern volatile int g_isink;

#include "tbb/spin_mutex.h"
#include "tbb/tbb_allocator.h"
#include "tbb/cache_aligned_allocator.h"
#include <deque>
extern void* volatile g_pointer;
static tbb::spin_mutex shared_lock;
// Takes the lock in the ways that the game does.
__declspec(noinline) void use_lock(int number)
{
    {
        tbb::spin_mutex::scoped_lock lock(shared_lock);
        total += number;
        g_pointer = malloc(number);
    }
    tbb::spin_mutex::scoped_lock lock;
    if (lock.try_acquire(shared_lock))
    {
        std::deque<tbb::task*, tbb::tbb_allocator<tbb::task*> > tasks;
        tasks.push_back((tbb::task*)g_pointer);
        g_pointer = tasks.front();
        tasks.pop_front();
        lock.release();
    }
    lock.acquire(shared_lock);
}
static int started = (use_lock(g_isink), 0) + run_tbb(g_isink + 1);
