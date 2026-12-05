#include <application_handler.hpp>
#include <packet_handler.hpp>
#include <tun_syscalls.hpp>
#include <udp.hpp>

#include <vector>

int main() {
    netstack::LinuxTunSyscalls syscalls;
    netstack::EchoHandler echo_handler;
    netstack::SyslogHandler syslog_handler;
    auto x = echo_handler.handle({}, 0);

    netstack::PacketHandler handler(
        syscalls, std::vector<netstack::UDPHandler::Binding>{{9000, &echo_handler}, {512, &syslog_handler}});
    handler.run();

    return 0;
}
