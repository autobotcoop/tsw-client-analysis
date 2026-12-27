// flags: /GS  /IC:\TSW_Analysis\libsrc\dl_boost-1.45.0\boost_1_45_0
// Uses Boost's network library as the game does: a service, a socket, a resolver, a timer.
#define _WIN32_WINNT 0x0501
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

// Receives the results.
struct Session {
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

// Uses the other things of the library: options, addresses, an acceptor, plain reads and writes.
KEEP void use_more(Session* session)
{
    boost::system::error_code problem;
    tcp::socket& socket = session->socket;
    boost::asio::socket_base::receive_buffer_size received(g_isink);
    boost::asio::socket_base::send_buffer_size sent(g_isink);
    boost::asio::ip::tcp::no_delay prompt(true);
    socket.open(tcp::v4(), problem);
    socket.get_option(received, problem);
    g_isink = received.value();
    socket.set_option(sent);
    socket.set_option(prompt);
    socket.set_option(received, problem);
    g_isink = (int)socket.available(problem);
    g_isink = (int)socket.read_some(boost::asio::buffer(session->data), problem);
    g_isink = (int)socket.write_some(boost::asio::buffer(session->data), problem);
    g_isink = socket.remote_endpoint(problem).port();
    g_isink = socket.local_endpoint(problem).port();
    socket.shutdown(tcp::socket::shutdown_both, problem);
    socket.cancel(problem);
    session->timer.cancel();
    session->timer.cancel(problem);
    session->service.post(boost::bind(&Session::waited, session, problem));
    session->service.dispatch(boost::bind(&Session::waited, session, problem));
    g_isink = (int)session->service.poll();
}
// Runs a session.
template<int number>
KEEP void run_session()
{
    try {
        Session session;
        tcp::resolver::query query(g_text, g_text);
        tcp::resolver::iterator place = session.resolver.resolve(query);
        session.timer.expires_from_now(boost::posix_time::seconds(g_isink + number));
        session.timer.async_wait(boost::bind(&Session::waited, &session, _1));
        session.socket.async_connect(*place, boost::bind(&Session::connected, &session, _1));
        use_more(&session);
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