# User-space network stack

A C++20 learning project implementing an IPv4 network stack on Linux through a TUN interface.

The stack uses `10.0.0.2`, with the host-side TUN address at `10.0.0.1/24`.
It currently implements ICMP echo and a UDP echo endpoint on port 9000. The next
goal is to build useful UDP services before implementing TCP: a syslog collector
for event ingestion and a local DNS responder for service-name lookups.

## Build

Requires Linux, a C++20 compiler, CMake 3.20 or newer, and GoogleTest/GoogleMock. On Ubuntu, install the test dependencies with `sudo apt install libgtest-dev libgmock-dev`.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

The executable is `build/network_stack`. Use `-DBUILD_TESTING=OFF` when configuring to build without test dependencies.

## Run

Create a persistent TUN interface owned by your user (repeat after reboot or WSL shutdown;
opening a new terminal alone does not require setup again):

```sh
./scripts/setup_tun.sh
./build/network_stack
```

The setup script requests `sudo` for system changes, creates `/dev/net/tun` if the TUN
driver is available but its device node is missing, and reuses an existing `tun0`.
It assigns only the host address `10.0.0.1`; `10.0.0.2` belongs to the user-space stack.

In separate terminals, run `sudo tcpdump -ni tun0 -vv -XX` and
`ping -I tun0 -c 3 10.0.0.2`. The program logs packet lengths and IP versions and
handles ICMP echo requests.

UDP port 9000 is bound to `EchoHandler`. The UDP implementation validates incoming
datagrams and constructs reply ports, lengths, and checksums. To check echo
interoperability while the stack is running, use:

```sh
python3 scripts/echo_test.py
```

## Formatting

VS Code's Microsoft C/C++ extension formats C++ files on save using `.clang-format`: four-space indentation, attached braces, and a 100-column wrapping target. Include order is preserved. Use Format Document to format manually.

For command-line formatting, install `clang-format` (`sudo apt install clang-format` on Ubuntu), then run:

```sh
clang-format -i include/*.hpp src/*.cpp tests/unit/*.cpp tests/support/*.hpp
```

## Current status

TUN packet reads and writes use RAII descriptor ownership and injectable syscalls, including cleanup. Unit tests cover descriptor moves, packet I/O, retries, and errors.

The executable passes received packets through IPv4 parsing and checksum
validation, then dispatches them to ICMP or UDP. Replies are constructed in the
packet buffer and written back to the TUN interface. UDP application handlers are
selected through port bindings; echo is the only application currently registered.

Tests cover IPv4 parsing and dispatch, ICMP, UDP, and TUN packet handling. The
extension work below is planned, not implemented. Record live interoperability
results and packet captures as each service is added.

## Planned extensions: useful UDP services before TCP

The aim is to model small infrastructure services that resemble components used
in enterprise systems. Each service should accept traffic from standard clients,
perform useful work, and expose enough information to explain failures or load.
Keep echo available as a diagnostic endpoint.

Implement the work in this order:

| Stage | Result | Evidence of completion |
| --- | --- | --- |
| 1. UDP foundation | Handlers can consume datagrams or send bounded replies | Tests cover multiple bindings, sender context, no reply, empty replies, and packet limits |
| 2. Syslog collector | Incoming events become structured log records | A standard sender produces records; bursts keep memory bounded and drops are counted |
| 3. Local DNS responder | Configured service names resolve to IPv4 addresses | `dig` receives correct answers and error responses; malformed queries are handled safely |
| 4. Runtime and verification | Services have configuration, shutdown, and observable behaviour | Reproducible integration checks, packet captures, and burst measurements are documented |

### 1. Prepare the UDP application interface

The current `ApplicationHandler::handle()` receives a mutable buffer and request
length, then returns a reply length. Extend this contract before adding services:

- Provide source and destination IP addresses and ports as request context.
- Distinguish consuming a datagram without replying from sending an empty UDP
  payload. An optional reply length is sufficient for the initial design.
- Give handlers an exact request span and an explicitly bounded response span.
  Document whether the spans share storage and how long they remain valid.
- Add a virtual destructor and document ownership: registered handlers must remain
  alive while their bindings are in use.
- Ensure port bindings behave consistently for unordered initialization,
  duplicate ports, null handlers, replacement, and removal.

At the packet layer, validate the local destination and IPv4 version, reject
fragments until reassembly exists, and define which IPv4 options are supported.
Bound outgoing datagrams by the configured interface MTU as well as buffer
capacity. Define closed-port behaviour, with ICMP Port Unreachable as a follow-up
that requires an error-response path beyond the current UDP reply interface.

**Done when:** tests cover invalid lengths, checksum failures, omitted IPv4 UDP
checksums, odd-length payloads, computed-zero checksum encoding, responses smaller
and larger than requests, multiple services, and the no-reply/empty-reply distinction.
Add an integration test for a complete IPv4/UDP exchange as well as handler tests.

### 2. Build a syslog collector

This service receives events from applications or network devices and writes
structured records. It exercises one-way ingestion: receiving a valid event does
not generate a UDP reply.

The first version should:

- Parse RFC 5424 messages, including severity, facility, timestamp, hostname,
  application, structured data, and message text.
- Record the observed sender endpoint and receive time separately from the
  identity claimed inside the message.
- Support severity filtering and JSON Lines output, with one record per line.
- Pass records through a bounded queue to a separate writer so disk I/O cannot
  stall packet reception. Define what happens when the queue is full.
- Count accepted, malformed, filtered, and queue-dropped messages.
- Load the listening port, output path, severity threshold, and queue limit from
  startup configuration.

Use UDP port 514 by default, with a configurable alternative. Syslog over UDP
carries one message per datagram and has no acknowledgement or retransmission;
successful reception does not guarantee durable storage. See the
[syslog message format](https://www.rfc-editor.org/rfc/rfc5424.html) and
[UDP transport specification](https://www.rfc-editor.org/rfc/rfc5426.html).

**Done when:** a standard syslog sender produces correctly parsed records,
malformed messages do not stop the service, no replies are sent, and burst tests
show bounded memory use with visible queue drops. Document shutdown flushing and
the handling of output failures.

### 3. Build a local DNS responder

This service maps configured names to IPv4 addresses. It exercises binary message
parsing and replies whose contents and sizes differ from their requests.

Keep the first version limited to a configured local zone:

- Serve static `A` records with configurable TTLs and case-insensitive lookup.
- Distinguish unknown names from existing names that lack the requested record
  type, and include the zone's SOA record in negative answers.
- Refuse queries outside the configured zone and define error handling for
  malformed or unsupported queries.
- Bound label lengths, message offsets, and compression-pointer traversal,
  including detection of pointer loops.
- Start with a conservative 512-byte UDP response limit and set the truncation
  flag when a complete answer does not fit. Document the initial EDNS policy.
- Load zone records at startup; defer recursive lookup, forwarding, and caching.

For example, once implemented and configured, this command should return the
address assigned to `api.lab.test`:

```sh
dig @10.0.0.2 api.lab.test A
```

Use [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html) for the message format.
The UDP-only service is an intermediate milestone: DNS servers must also support
TCP, making DNS over TCP a useful first application for the next transport layer.
See [DNS transport requirements](https://www.rfc-editor.org/rfc/rfc9210.html).

**Done when:** `dig` verifies positive answers, negative answers, refused queries,
and truncation. Parser tests cover truncated messages, invalid lengths, and
compression loops without crashes or unbounded work.

### 4. Prepare the runtime and move to TCP

Add graceful shutdown, startup configuration, and counters for received packets,
invalid packets, application results, and dropped work. Keep routine per-packet
logging optional so measurements reflect packet processing rather than terminal
output. Introduce `epoll` and monotonic timers when multiple I/O sources or periodic
work require them; those mechanisms will also support TCP retransmission.

Before starting TCP, run both UDP services alongside echo, capture representative
traffic, and record reproducible burst tests with throughput, latency where
applicable, CPU use, and drops. Include the environment and offered load so the
results can be compared after later changes.

Then implement TCP connection establishment, data transfer, connection close, and
retransmission. Reuse the DNS parser and record lookup behind a TCP adapter, adding
DNS stream framing and handling partial reads and writes.

IPv6, Ethernet/TAP, routing, fragmentation support, and advanced TCP features are outside the initial scope. Intended for a local lab environment.
