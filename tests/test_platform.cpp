#include "platform/platform.hpp"

#include <cstdio>
#include <filesystem>
#include <random>
#include <string>
#include <vector>

namespace {

int failures = 0;
int checks = 0;

void check(bool condition, const char* what) {
    ++checks;
    if (!condition) {
        ++failures;
        std::printf("  FAIL %s\n", what);
    } else {
        std::printf("  ok   %s\n", what);
    }
}

std::filesystem::path makeScratchDirectory() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 0xFFFFFF);
    const auto path = std::filesystem::temp_directory_path() /
                      ("ledgerase-platform-test-" + std::to_string(dist(gen)));
    std::error_code ec;
    std::filesystem::create_directories(path, ec);
    return path;
}

bool contains(const std::vector<char>& bytes, const std::string& text) {
    return std::string(bytes.begin(), bytes.end()).find(text) != std::string::npos;
}

} // namespace

int main() {
    std::printf("platform: path and handle abstraction\n");
    const auto root = makeScratchDirectory();

    const auto filePath = root / "payload.bin";
    const std::string payload = "ledgerase platform bytes";
    {
        auto created = ledgerase::platform::File::createExclusive(filePath.string(), 0600);
        check(created.ok(), "an exclusive file can be created");
        if (created.ok()) {
            auto written = created.value().write(payload.data(), payload.size());
            check(written.ok() && written.value() == payload.size(),
                  "the write reports every byte");
            check(created.value().sync().ok(), "the file can be flushed");
            check(created.value().isOpen(), "the handle is open before scope exit");
        }
    }

    auto status = ledgerase::platform::statusOfPath(filePath.string());
    check(status.ok() && status.value().regularFile, "a regular file is classified");
    check(status.ok() && status.value().size == payload.size(),
          "the path status reports the size");

    {
        auto opened = ledgerase::platform::File::open(filePath.string(), true, true);
        check(opened.ok(), "the file can be reopened read-only");
        if (opened.ok()) {
            std::vector<char> buffer(payload.size());
            auto read = opened.value().read(buffer.data(), buffer.size());
            check(read.ok() && read.value() == payload.size(),
                  "the whole payload is read");
            check(contains(buffer, payload), "the payload round-trips");
            auto written = opened.value().write("x", 1);
            check(written.isError(), "a read-only handle refuses writes");
        }
    }

    const auto renamed = root / "renamed.bin";
    check(ledgerase::platform::renameFile(filePath.string(), renamed.string()).ok(),
          "a file can be renamed");

    const auto linked = root / "linked.bin";
    check(ledgerase::platform::linkFile(renamed.string(), linked.string()).ok(),
          "a file can be linked without replacing");
    check(ledgerase::platform::linkFile(renamed.string(), linked.string()).isError(),
          "a second link refuses to replace the destination");

    check(ledgerase::platform::removeFile(linked.string()).ok(),
          "a file can be removed");
    check(!std::filesystem::exists(linked), "the removed name is gone");
    check(!ledgerase::platform::statusOfPath(linked.string()).ok(),
          "a missing path is reported as an error");

    check(ledgerase::platform::directoryIsWritable(root.string()),
          "a writable directory is recognised");
    check(ledgerase::platform::effectiveUserId() ==
              ledgerase::platform::userIdForName(
                  ledgerase::platform::userNameForId(
                      ledgerase::platform::effectiveUserId())),
          "the effective user round-trips through the account database");
    check(ledgerase::platform::processId() != 0, "the process has an id");

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    check(!ec, "the scratch tree is cleaned up");

    std::printf("%d check(s), %d failure(s)\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
