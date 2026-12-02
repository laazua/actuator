#include "net/unique_fd.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cassert>
#include <utility>

namespace {

bool fd_is_valid(int fd) {
    return fd >= 0 && ::fcntl(fd, F_GETFD) != -1;
}

void test_default_invalid() {
    actuator::net::UniqueFd fd;
    assert(!fd.valid());
    assert(fd.get() == -1);
}

void test_reset_closes_old_fd() {
    int fds[2] = {-1, -1};
    assert(::pipe(fds) == 0);
    actuator::net::UniqueFd fd(fds[0]);
    assert(fd.valid());
    assert(fd_is_valid(fds[0]));

    fd.reset(fds[1]);
    assert(fd.get() == fds[1]);
    assert(!fd_is_valid(fds[0]));  // old closed
    assert(fd_is_valid(fds[1]));

    fd.reset();
    assert(!fd.valid());
    assert(!fd_is_valid(fds[1]));
}

void test_move_semantics() {
    int fds[2] = {-1, -1};
    assert(::pipe(fds) == 0);
    actuator::net::UniqueFd a(fds[0]);
    actuator::net::UniqueFd b(std::move(a));
    assert(!a.valid());
    assert(b.valid());
    assert(b.get() == fds[0]);
    assert(fd_is_valid(fds[0]));

    actuator::net::UniqueFd c(fds[1]);
    c = std::move(b);
    assert(!b.valid());
    assert(c.get() == fds[0]);
    assert(!fd_is_valid(fds[1]));  // replaced fd closed
    assert(fd_is_valid(fds[0]));

    c.reset();
    assert(!fd_is_valid(fds[0]));
}

void test_release() {
    int fds[2] = {-1, -1};
    assert(::pipe(fds) == 0);
    actuator::net::UniqueFd fd(fds[0]);
    int raw = fd.release();
    assert(raw == fds[0]);
    assert(!fd.valid());
    assert(fd_is_valid(raw));
    ::close(raw);
    ::close(fds[1]);
}

}  // namespace

int main() {
    test_default_invalid();
    test_reset_closes_old_fd();
    test_move_semantics();
    test_release();
    return 0;
}
