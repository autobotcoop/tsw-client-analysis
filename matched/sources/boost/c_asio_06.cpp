// flags: /GS  /IC:\TSW_Analysis\libsrc\dl_boost-1.45.0\boost_1_45_0
// Uses Boost's network library as the game does: a service, a socket, a resolver, a timer.
#define _WIN32_WINNT 0x0501
#define NDEBUG
#define BOOST_ALL_NO_LIB
#define BOOST_REGEX_NO_LIB
#define BOOST_NO_EXCEPTIONS
#include <exception>
namespace boost {
// The game's own handler, which does nothing.
void throw_exception(const std::exception&) {}
}  // namespace boost
#include <boost/asio.hpp>
#include <boost/bind.hpp>
#include "two.h"

using boost::asio::ip::tcp;

void sleep_a_while(int count);

// What stands before the pointer to the table of shared bases in the client's class (0x88 bytes).
struct Front {
    virtual ~Front() {}
    char room[132];
};

// A base that several classes share.
struct Shared {
    virtual ~Shared() {}
    int count;
};

// Receives the results.
struct Session : Front, virtual Shared {
    boost::asio::io_service service;
    boost::asio::io_service::work work;
    tcp::resolver resolver;
    tcp::socket socket;
    boost::asio::deadline_timer timer;
    char data[1024];
    Session() : work(service), resolver(service), socket(service), timer(service) {}
    void read(const boost::system::error_code& error, size_t size);
    void written(const boost::system::error_code& error, size_t size);
    void connected(const boost::system::error_code& error);
    void waited(const boost::system::error_code& error);
    void resolved(const boost::system::error_code& error, tcp::resolver::iterator place);
};

// Handles what was read.
KEEP void Session::read(const boost::system::error_code& error, size_t size)
{
    if (error) {
        const std::string text = error.message();
        g_pointer = (void*)text.c_str();
        g_isink = error == boost::asio::error::eof;
        return;
    }
    g_isink = size;
    socket.async_read_some(boost::asio::buffer(data), boost::bind(&Session::read, this, _1, _2));
}

// Handles what was written.
KEEP void Session::written(const boost::system::error_code& error, size_t size)
{
    g_isink = error ? 0 : size;
}

// Handles a connection.
KEEP void Session::connected(const boost::system::error_code& error)
{
    if (error) throw boost::system::system_error(error, "connect");
    boost::asio::async_write(socket, boost::asio::buffer(data),
                             boost::bind(&Session::written, this, _1, _2));
    socket.async_read_some(boost::asio::buffer(data), boost::bind(&Session::read, this, _1, _2));
}

// Handles the end of a wait.
KEEP void Session::waited(const boost::system::error_code& error)
{
    if (error == boost::asio::error::operation_aborted) return;
    boost::system::error_code ignored;
    socket.close(ignored);
    g_isink = ignored.value();
}

// Handles the places that a name stands for.
KEEP void Session::resolved(const boost::system::error_code& error, tcp::resolver::iterator place)
{
    if (error || place == tcp::resolver::iterator()) return;
    socket.async_connect(*place, boost::bind(&Session::connected, this, _1));
}

// Opens a connection in the blocking way: one option, a connect, the other side's address.
KEEP void open_plainly(Session* session, const tcp::endpoint& place)
{
    tcp::socket& socket = session->socket;
    socket.open(place.protocol());
    socket.set_option(boost::asio::socket_base::reuse_address(true));
    socket.connect(place);
    g_isink = socket.remote_endpoint().port();
}
// Starts a read and a write with flags.
KEEP void start_both(Session* session)
{
    session->socket.async_receive(boost::asio::buffer(session->data), g_isink,
                                  boost::bind(&Session::read, session, _1, _2));
    session->socket.async_send(boost::asio::buffer(session->data), g_isink,
                               boost::bind(&Session::written, session, _1, _2));
}
// Asks for the time of day here and at Greenwich, from several places.
template<int number>
KEEP void read_clocks()
{
    using boost::posix_time::microsec_clock;
    const boost::posix_time::ptime here = microsec_clock::local_time();
    const boost::posix_time::ptime there = microsec_clock::universal_time();
    g_isink = (int)(here - there).total_milliseconds() + number;
}

// Keeps the clocks above in the program.
void (*volatile k_clocks[])() = {&read_clocks<0>, &read_clocks<1>, &read_clocks<2>,
                                 &read_clocks<3>};
// Runs a session.
template<int number>
KEEP void run_session()
{
    try {
        Session session;
        tcp::resolver::query query(g_text, g_text);
        session.resolver.async_resolve(query, boost::bind(&Session::resolved, &session, _1, _2));
        session.timer.expires_from_now(boost::posix_time::seconds(g_isink + number));
        session.timer.async_wait(boost::bind(&Session::waited, &session, _1));
        open_plainly(&session, tcp::endpoint(boost::asio::ip::address_v4::loopback(),
                                             (unsigned short)g_isink));
        start_both(&session);
        k_clocks[number]();
        sleep_a_while(g_isink);
        g_isink = session.service.run();
        session.service.stop();
        session.service.reset();
    } catch (const boost::system::system_error& failure) {
        g_pointer = (void*)failure.what();
    } catch (const std::exception& failure) {
        g_pointer = (void*)failure.what();
    }
}

// Keeps the functions above in the program.
void (*volatile k_sessions[])() = {&run_session<0>, &run_session<1>, &run_session<2>};