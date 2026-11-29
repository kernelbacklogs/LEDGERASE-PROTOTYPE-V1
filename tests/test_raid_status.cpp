// RAID safety fact: "no RAID" must be established, not assumed.
//
// The old boolean check collapsed "sysfs says there is no array" and "sysfs
// could not be inspected" into the same `false`, so a device whose RAID state
// was unknown passed preflight. Here the platform answer is tri-state and the
// safety report turns UNDETERMINED into a blocking failure.
//
// No real block device and no privilege are needed: raidStatus() takes a sysfs
// base directory, so every state is driven through a synthetic /sys-shaped tree
// under a temporary directory.

#include "ledgerase/safety.hpp"
#include "platform/linux/linux.hpp"

#include "test_support.hpp"

#include <cstdio>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <string>

using namespace ledgerase;
namespace plat = ledgerase::platform::linux;
namespace fs = std::filesystem;

namespace {

int g_failures = 0;

void check(bool condition, const std::string& what) {
    if (condition) {
        std::printf("  ok   %s\n", what.c_str());
        return;
    }
    std::printf("  FAIL %s\n", what.c_str());
    ++g_failures;
}

const SafetyCheck* findCheck(const SafetyReport& report, const std::string& name) {
    for (const SafetyCheck& c : report.checks) {
        if (c.name == name) return &c;
    }
    return nullptr;
}

struct Fixture {
    fs::path root;

    Fixture() : root(fs::temp_directory_path() / ("ledgerase-raid-status-test-" + std::to_string(static_cast<long long>(::getpid())))) {
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "block", ec);
    }

    ~Fixture() {
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    fs::path sysfs() const { return root; }
};

void testTriStateFromSysfs() {
    std::printf("raid: sysfs establishes in-use, not-in-use and undetermined\n");
    Fixture f;
    fs::create_directories(f.root / "block/clean-disk");

    check(plat::raidStatus("/dev/clean-disk", f.sysfs().string()) ==
              plat::RaidStatus::NOT_IN_USE,
          "a readable sysfs entry with no md metadata means not in use");

    fs::create_directories(f.root / "block/array/md");
    { std::ofstream out(f.root / "block/array/md/level"); out << "raid1\n"; }
    check(plat::raidStatus("/dev/array", f.sysfs().string()) ==
              plat::RaidStatus::IN_USE,
          "an md array with a level file is in use");

    fs::create_directories(f.root / "block/member/holders/md0");
    check(plat::raidStatus("/dev/member", f.sysfs().string()) ==
              plat::RaidStatus::IN_USE,
          "a device held by an md array is in use");

    fs::create_directories(f.root / "block/empty-holders/holders");
    check(plat::raidStatus("/dev/empty-holders", f.sysfs().string()) ==
              plat::RaidStatus::NOT_IN_USE,
          "a readable holders directory with no md entry means not in use");

    check(plat::raidStatus("/dev/missing-disk", f.sysfs().string()) ==
              plat::RaidStatus::UNDETERMINED,
          "no sysfs entry is undetermined, not 'no RAID'");

    fs::create_directories(f.root / "block/malformed");
    { std::ofstream out(f.root / "block/malformed/md"); out << "not a directory\n"; }
    check(plat::raidStatus("/dev/malformed", f.sysfs().string()) ==
              plat::RaidStatus::UNDETERMINED,
          "malformed md metadata is undetermined, not 'no RAID'");

    fs::create_directories(f.root / "block/no-level/md");
    check(plat::raidStatus("/dev/no-level", f.sysfs().string()) ==
              plat::RaidStatus::UNDETERMINED,
          "an md directory without a level file is undetermined");

    check(plat::raidStatus("", f.sysfs().string()) ==
              plat::RaidStatus::UNDETERMINED,
          "an empty device name is undetermined");
}

void testUndeterminedBlocksSanitization() {
    std::printf("raid: an unknown state is a critical safety failure\n");
    SafetyManager manager;
    const auto report = manager.checkDeviceSafety(
        "/dev/ledgerase-raid-nonexistent-qq", false, true);
    check(report.ok(), "a report is produced for a device with no sysfs entry");
    if (report.isError()) return;

    const SafetyCheck* raid = findCheck(report.value(), "RAID Check");
    check(raid != nullptr, "the report contains a RAID Check");
    if (raid != nullptr) {
        check(raid->result == SafetyCheckResult::FAIL,
              "an undetermined RAID state fails the check");
        check(raid->critical,
              "and it is critical, so --force cannot wave it through");
        check(!raid->recommendation.empty(),
              "the operator is told how to establish the state");
    }
    check(report.value().hasCriticalFailure,
          "an undetermined RAID state blocks the operation overall");
}

void testDiskImageIsNotSubjectToRaid() {
    std::printf("raid: a regular file is not a block device with RAID\n");
    Fixture f;
    const fs::path image = f.root / "image.img";
    { std::ofstream out(image, std::ios::binary | std::ios::trunc); out << "x"; }

    SafetyManager manager;
    const auto report = manager.checkDeviceSafety(image.string(), false, true);
    check(report.ok(), "a report is produced for a disk image");
    if (report.isError()) return;

    const SafetyCheck* raid = findCheck(report.value(), "RAID Check");
    check(raid != nullptr, "the report contains a RAID Check");
    if (raid != nullptr) {
        check(raid->result == SafetyCheckResult::PASS,
              "RAID does not apply to a disk image");
    }
}

} // namespace

int main() {
    testTriStateFromSysfs();
    testUndeterminedBlocksSanitization();
    testDiskImageIsNotSubjectToRaid();

    if (g_failures == 0) {
        std::printf("\nall RAID status checks passed\n");
        return 0;
    }
    std::printf("\n%d check(s) failed\n", g_failures);
    return 1;
}
