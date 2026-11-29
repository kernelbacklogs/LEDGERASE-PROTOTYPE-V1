#pragma once

#include "ledgerase/safety.hpp"
#include "platform/platform.hpp"

#include <string>
#include <vector>

namespace ledgerase::detail {

// The host facts that decide the device safety checks. Kept separate from the
// platform calls so the decision logic can be tested with an UNKNOWN fact,
// without having to make the running host unreadable.
struct DeviceSafetyFacts {
    std::string devicePath;
    platform::PlatformValue<bool> mounted;
    platform::PlatformValue<std::vector<std::string>> mountPoints;
    platform::PlatformValue<bool> systemDisk;
    platform::PlatformValue<bool> bootDisk;
    platform::PlatformValue<std::vector<std::string>> activeSwapDevices;
    platform::PlatformValue<bool> deviceMapperInUse;
    platform::PlatformValue<bool> lvmInUse;
    platform::PlatformValue<bool> raidInUse;
};

// Builds the mount/system/boot/swap/device-mapper/LVM/RAID part of the report.
// Every unestablished fact must produce a blocking FAIL for the checks that can
// destroy the running system, and must never produce PASS.
SafetyReport evaluateDeviceSafety(const DeviceSafetyFacts& facts,
                                  bool requireUnmounted,
                                  bool allowSystemDisk);

} // namespace ledgerase::detail
