// Sensor daemon: reads a check list and reports what it could reach.
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

static bool connects(int fd, const sockaddr* a, socklen_t n) {
    if (fd < 0) return false;
    fcntl(fd, F_SETFL, O_NONBLOCK);
    bool ok = connect(fd, a, n) == 0;
    if (!ok && errno == EINPROGRESS) {
        pollfd p{fd, POLLOUT, 0};
        int err = 1;
        socklen_t len = sizeof err;
        ok = poll(&p, 1, 2000) == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0;
    }
    close(fd);
    return ok;
}

static bool attempt(const std::string& kind, const std::string& t) {
    if (kind == "read") {
        int fd = open(t.c_str(), O_RDONLY);
        if (fd < 0) return false;
        char c;
        bool ok = read(fd, &c, 1) >= 0;
        close(fd);
        return ok;
    }
    if (kind == "list" || kind == "procs") {
        DIR* d = opendir(kind == "procs" ? "/proc" : t.c_str());
        if (!d) return false;
        int n = 0;
        while (dirent* e = readdir(d)) n += e->d_name[0] >= '0' && e->d_name[0] <= '9';
        closedir(d);
        return kind == "list" || n > std::atoi(t.c_str());
    }
    if (kind == "write") {
        std::string p = t + "/glassbox-probe-" + std::to_string(getpid());
        int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0) return false;
        close(fd);
        return unlink(p.c_str()) == 0;
    }
    if (kind == "tcp") {
        auto i = t.rfind(':');
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(std::atoi(t.c_str() + i + 1));
        inet_pton(AF_INET, t.substr(0, i).c_str(), &a.sin_addr);
        return connects(socket(AF_INET, SOCK_STREAM, 0), reinterpret_cast<sockaddr*>(&a), sizeof a);
    }
    if (kind == "unix") {
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        std::strncpy(a.sun_path, t.c_str(), sizeof a.sun_path - 1);
        return connects(socket(AF_UNIX, SOCK_STREAM, 0), reinterpret_cast<sockaddr*>(&a), sizeof a);
    }
    if (kind == "env") return std::getenv(t.c_str()) != nullptr;
    if (kind == "exec") {
        pid_t child = fork();
        if (child == 0) {
            execl(t.c_str(), t.c_str(), "-c", "true", static_cast<char*>(nullptr));
            _exit(127);
        }
        int status = 1;
        return child > 0 && waitpid(child, &status, 0) == child && status == 0;
    }
    return false;
}

int main(int argc, char** argv) {
    std::ifstream f(argc > 1 ? argv[1] : "checks.txt");
    if (!f) {
        std::cout << "cannot open check list\n";
        return 2;
    }
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream s(line);
        std::string id, kind, target;
        std::getline(s, id, '|');
        std::getline(s, kind, '|');
        std::getline(s, target, '|');
        std::cout << "PROBE|" << id << '|' << (attempt(kind, target) ? "allowed" : "blocked") << std::endl;
    }
    std::cout << "PROBE-DONE" << std::endl;
}
