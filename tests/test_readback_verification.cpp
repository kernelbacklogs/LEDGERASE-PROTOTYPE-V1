// Read-back verification: capacity, partial sectors, and failure accounting.
//
// These tests use regular files and /dev/zero / /dev/null, never a storage
// device. /dev/zero is useful because fstat reports a size of zero while reads
// supply data at the caller's capacity, which is the shape of a block device.

#include "ledgerase/sanitization.hpp"
#include "ledgerase/verification.hpp"
#include "ledgerase/policy.hpp"

#include <cstdio>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

using namespace ledgerase;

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

namespace fs = std::filesystem;

fs::path makeZeroFile(const fs::path& path, size_t bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    const std::vector<char> zeros(bytes, 0);
    out.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
    return path;
}

void setByte(const fs::path& path, uint64_t offset, uint8_t value) {
    std::fstream stream(path, std::ios::binary | std::ios::in | std::ios::out);
    stream.seekp(static_cast<std::streamoff>(offset));
    stream.put(static_cast<char>(value));
}

void testFullReadUsesCapacityNotStatSize() {
    std::printf("full read-back uses the supplied capacity\n");
    const fs::path zero = "/dev/zero";
    if (!fs::exists(zero)) {
        std::printf("  SKIP /dev/zero is not available\n");
        return;
    }
    const auto result = readBackVerifyEverySector(zero.string(), 4096, 512);
    check(result.ok(), "the read-back runs against /dev/zero");
    if (result.isError()) {
        return;
    }
    const ReadBackReport& report = result.value();
    check(report.exhaustive, "the report is marked exhaustive");
    check(report.samplesChecked == 8, "eight sectors were attempted");
    check(report.samplesRead == 8, "eight sectors were read");
    check(report.samplesFailed == 0, "no read failed");
    check(report.samplesMismatched == 0, "no sector mismatched");
    check(report.bytesRead == 4096, "the whole capacity was read");
    check(report.passed, "the zero-filled device passes");
    check(report.coveredFraction == 1.0, "the coverage is the whole target");
}

void testFullReadHandlesNonBlockMultiple() {
    std::printf("full read-back handles a partial final sector\n");
    const fs::path dir = fs::temp_directory_path() / ("ledgerase-readback-test-" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const fs::path file = makeZeroFile(dir / "odd-size.img", 1000);
    const auto result = readBackVerifyEverySector(file.string(), 1000, 512);
    check(result.ok(), "the read-back runs");
    if (!result.isError()) {
        const ReadBackReport& report = result.value();
        check(report.samplesChecked == 2, "two sectors cover a 1000-byte target");
        check(report.samplesRead == 2, "both sectors were read");
        check(report.bytesRead == 1000, "the partial final sector was counted");
        check(report.passed, "the zero-filled target passes");
    }
    fs::remove_all(dir, ec);
}

void testFullReadDetectsMismatchAndShortRead() {
    std::printf("full read-back separates mismatches from read failures\n");
    const fs::path dir = fs::temp_directory_path() / ("ledgerase-readback-test-" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const fs::path dirty = makeZeroFile(dir / "dirty.img", 1024);
    setByte(dirty, 600, 0xFF);
    const auto dirtyResult = readBackVerifyEverySector(dirty.string(), 1024, 512);
    check(dirtyResult.ok(), "the dirty target can be read");
    if (!dirtyResult.isError()) {
        const ReadBackReport& report = dirtyResult.value();
        check(report.samplesChecked == 2, "both sectors were attempted");
        check(report.samplesRead == 2, "both sectors were read");
        check(report.samplesMismatched == 1, "the changed sector is a mismatch");
        check(report.samplesFailed == 0, "a mismatch is not an I/O failure");
        check(!report.passed, "a mismatch does not pass");
    }

    const fs::path shortFile = makeZeroFile(dir / "short.img", 512);
    const auto shortResult =
        readBackVerifyEverySector(shortFile.string(), 2048, 512);
    check(shortResult.ok(), "the short target can be read");
    if (!shortResult.isError()) {
        const ReadBackReport& report = shortResult.value();
        check(report.samplesChecked == 4, "four sectors were attempted");
        check(report.samplesRead == 1, "only the present sector was read");
        check(report.samplesFailed == 3, "the missing sectors are failures");
        check(report.samplesMismatched == 0, "missing data is not a mismatch");
        check(!report.passed, "an incomplete read does not pass");
        check(report.detail.find("could not be read") != std::string::npos,
              "the detail names the read failure");
    }

    fs::remove_all(dir, ec);
}

void testSampledReadAccounting() {
    std::printf("sampled read-back accounts for every requested sample\n");
    const fs::path dir = fs::temp_directory_path() / ("ledgerase-readback-test-" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const fs::path clean = makeZeroFile(dir / "clean.img", 8192);
    const auto cleanResult = readBackVerifyOverwrite(clean.string(), 8192, 512, 8);
    check(cleanResult.ok(), "the clean sample runs");
    if (!cleanResult.isError()) {
        const ReadBackReport& report = cleanResult.value();
        check(!report.exhaustive, "the report is marked sampled");
        check(report.samplesChecked == 8, "eight samples were attempted");
        check(report.samplesRead == 8, "eight samples were read");
        check(report.samplesFailed == 0, "no sample failed");
        check(report.samplesMismatched == 0, "no sample mismatched");
        check(report.passed, "the clean sample passes");
    }

    const fs::path dirty = makeZeroFile(dir / "dirty.img", 8192);
    setByte(dirty, 0, 0xFF);
    const auto dirtyResult = readBackVerifyOverwrite(dirty.string(), 8192, 512, 8);
    check(dirtyResult.ok(), "the dirty sample runs");
    if (!dirtyResult.isError()) {
        const ReadBackReport& report = dirtyResult.value();
        check(report.samplesRead == 8, "all eight samples were read");
        check(report.samplesMismatched == 1, "the changed sample is a mismatch");
        check(report.samplesFailed == 0, "a mismatch is not an I/O failure");
        check(!report.passed, "a mismatch does not pass");
    }

    const fs::path shortFile = makeZeroFile(dir / "short.img", 512);
    const auto shortResult =
        readBackVerifyOverwrite(shortFile.string(), 4096, 512, 2);
    check(shortResult.ok(), "the short sample runs");
    if (!shortResult.isError()) {
        const ReadBackReport& report = shortResult.value();
        check(report.samplesChecked == 2, "two samples were attempted");
        check(report.samplesRead == 1, "one sample was read");
        check(report.samplesFailed == 1, "the missing sample is a failure");
        check(!report.passed, "an incomplete sample does not pass");
    }

    const fs::path nullDevice = "/dev/null";
    if (fs::exists(nullDevice)) {
        const auto seekFailure =
            readBackVerifyOverwrite(nullDevice.string(), 4096, 512, 4);
        check(seekFailure.ok(), "the seek-failure target is opened");
        if (!seekFailure.isError()) {
            const ReadBackReport& report = seekFailure.value();
            check(report.samplesChecked == 4, "four samples were attempted");
            check(report.samplesRead == 0, "no sample was read");
            check(report.samplesFailed == 4, "every sample is an I/O failure");
            check(!report.passed, "failed seeks never pass");
            check(report.detail.find("could not be read") != std::string::npos,
                  "the detail names the incomplete sample");
        }
    }

    fs::remove_all(dir, ec);
}


void testVerificationResultSeparatesFailureFromIncomplete() {
    std::printf("verification separates a mismatch from a read failure\n");
    const fs::path dir = fs::temp_directory_path() / ("ledgerase-readback-test-" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    VerificationEngine engine;
    JobStatus status;
    status.state = JobState::COMPLETED;
    status.jobId = "readback-test";

    SanitizationPlan dirtyPlan;
    dirtyPlan.device.path = makeZeroFile(dir / "dirty-verify.img", 4096).string();
    dirtyPlan.device.capacityBytes = 4096;
    dirtyPlan.device.logicalBlockSize = 512;
    dirtyPlan.verifyDepth = SanitizationPlan::VerifyDepth::FULL;
    setByte(dirtyPlan.device.path, 0, 0xFF);

    const auto dirty = engine.verifyOverwrite(dirtyPlan, status);
    check(dirty.isError() == false, "the dirty verification runs");
    if (!dirty.isError()) {
        check(dirty.value().result == VerificationResult::FAIL,
              "a mismatch is a FAIL");
    }

    const fs::path nullDevice = "/dev/null";
    if (fs::exists(nullDevice)) {
        SanitizationPlan unreadablePlan;
        unreadablePlan.device.path = nullDevice.string();
        unreadablePlan.device.capacityBytes = 4096;
        unreadablePlan.device.logicalBlockSize = 512;
        unreadablePlan.verifyDepth = SanitizationPlan::VerifyDepth::FULL;

        const auto unreadable = engine.verifyOverwrite(unreadablePlan, status);
        check(unreadable.isError() == false, "the unreadable verification runs");
        if (!unreadable.isError()) {
            check(unreadable.value().result == VerificationResult::INCONCLUSIVE,
                  "a read failure alone is INCONCLUSIVE, not FAIL");
            check(unreadable.value().scope.size() >= 1 &&
                      unreadable.value().scope.front().find("incomplete") !=
                          std::string::npos,
                  "the scope says the exhaustive check is incomplete");
        }
    }

    fs::remove_all(dir, ec);
}

void testZeroCapacityIsRejected() {
    std::printf("zero capacity is rejected, not reported as a pass\n");
    const fs::path zero = "/dev/zero";
    if (!fs::exists(zero)) {
        return;
    }
    check(readBackVerifyEverySector(zero.string(), 0, 512).isError(),
          "full read-back refuses zero capacity");
    check(readBackVerifyOverwrite(zero.string(), 0, 512, 4).isError(),
          "sampled read-back refuses zero capacity");
}

bool anyStepContains(const std::vector<std::string>& steps,
                     const std::string& needle) {
    for (const std::string& step : steps) {
        if (step.find(needle) != std::string::npos) return true;
    }
    return false;
}

void testVerificationPlanReflectsSelectedDepth() {
    std::printf("the verification plan states the selected read-back depth\n");
    SanitizationPolicyEngine engine(SanitizationPolicyEngine::createDefaultPolicy());

    const auto sampled = engine.getVerificationPlan(
        SanitizationMethod::OVERWRITE_HOST, SanitizationPlan::VerifyDepth::SAMPLED);
    check(anyStepContains(sampled, "sampled sectors"),
          "the sampled plan says sectors are sampled");
    check(!anyStepContains(sampled, "every sector"),
          "the sampled plan does not claim full coverage");

    const auto full = engine.getVerificationPlan(
        SanitizationMethod::OVERWRITE_HOST, SanitizationPlan::VerifyDepth::FULL);
    check(anyStepContains(full, "every sector"),
          "the full plan says every sector is read back");
    check(!anyStepContains(full, "sampled"),
          "the full plan no longer describes a sample");

    SanitizationPlanner planner(engine);
    SanitizationPlan plan;
    plan.selectedMethod = SanitizationMethod::OVERWRITE_HOST;
    plan.verificationPlan = sampled;
    planner.applyVerifyDepth(plan, SanitizationPlan::VerifyDepth::FULL);
    check(plan.verifyDepth == SanitizationPlan::VerifyDepth::FULL,
          "applying the depth updates the field");
    check(anyStepContains(plan.verificationPlan, "every sector"),
          "applying the depth also regenerates the steps");

    const auto shortReport = planner.generatePlanReport(plan, false);
    check(shortReport.ok(), "a short plan report is produced");
    if (shortReport.ok()) {
        check(shortReport.value().find("full read-back of every sector") !=
                  std::string::npos,
              "the short report describes a full read-back");
        check(shortReport.value().find("read-back of sampled sectors") ==
                  std::string::npos,
              "the short report does not still say sampled");
    }

    const auto longReport = planner.generatePlanReport(plan, true);
    check(longReport.ok(), "a verbose plan report is produced");
    if (longReport.ok()) {
        check(longReport.value().find("Verification Depth: full") !=
                  std::string::npos,
              "the verbose report names the depth");
        check(longReport.value().find("Read back every sector") !=
                  std::string::npos,
              "the verbose report lists the full read-back step");
    }
}

} // namespace

int main() {
    testFullReadUsesCapacityNotStatSize();
    testFullReadHandlesNonBlockMultiple();
    testFullReadDetectsMismatchAndShortRead();
    testSampledReadAccounting();
    testVerificationResultSeparatesFailureFromIncomplete();
    testZeroCapacityIsRejected();
    testVerificationPlanReflectsSelectedDepth();

    if (g_failures == 0) {
        std::printf("\nAll read-back checks passed.\n");
        return 0;
    }
    std::printf("\n%d check(s) failed.\n", g_failures);
    return 1;
}
