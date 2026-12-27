// flags: /GS /EHsc /IC:\TSW_Analysis\libsrc\dl_boost-1.45.0\boost_1_45_0
// Uses Boost's threads from a file with exceptions, as the rest of the game's code has them.
#define NDEBUG
#define BOOST_ALL_NO_LIB
#define BOOST_THREAD_USE_LIB
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>
#include <boost/thread.hpp>
#include "two.h"

// Sleeps for a while.
KEEP void sleep_a_while(int count)
{
    boost::this_thread::sleep(boost::posix_time::milliseconds(count));
}

// Starts a thread that a shared pointer keeps, made in one block.
boost::shared_ptr<boost::thread> g_kept;

// Runs in the thread.
void run_kept()
{
    g_isink = 5;
}

// Makes the thread.
int start_kept(int number)
{
    g_kept = boost::make_shared<boost::thread>(&run_kept);
    return number;
}

int g_kept_started = start_kept(g_isink);
